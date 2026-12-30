defmodule Doqx.Client do
  @moduledoc """
  Supervised DoQ connection owner. Pass `:host` and optionally `:name` in the
  child options, along with any option of `Doqx.connect/2`.

  The client connects when it starts. If the connection is later lost, for example
  to an idle timeout, queries in flight fail and the next query reconnects. Set
  `:keep_alive_interval` to hold an idle connection open. `Doqx.close/1` stops
  the client for good.
  """
  use GenServer

  alias Doqx.{DNS, Error, Message, Options, Question, Telemetry, Transport, Wire}
  alias Doqx.Client.Transaction

  @doc "Starts a linked owner and authenticates the resolver before returning."
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    with {:ok, config} <- Options.client(opts) do
      GenServer.start_link(__MODULE__, {config, nil}, Options.named_options(config.name))
    end
  end

  @doc false
  def child_spec(opts) do
    %{
      id: opts[:name] || {__MODULE__, make_ref()},
      start: {__MODULE__, :start_link, [opts]},
      restart: :transient
    }
  end

  @doc false
  def connect(host, opts) do
    with true <- Keyword.keyword?(opts) and not Keyword.has_key?(opts, :host),
         {:ok, config} <- Options.client([{:host, host} | opts]) do
      case GenServer.start(__MODULE__, {config, self()}, Options.named_options(config.name)) do
        {:ok, _} = success ->
          success

        {:error, %Error{}} = failure ->
          failure

        {:error, {:already_started, _}} ->
          {:error, Error.new(:invalid_options, :connect, :name_taken)}

        {:error, _} ->
          {:error, Error.new(:internal, :connect, :owner_start, 1)}
      end
    else
      false -> {:error, Error.invalid_option(if(Keyword.keyword?(opts), do: :host))}
      error -> error
    end
  end

  @doc false
  def resolve(client, name, type, opts) do
    request(client, opts, [timeout: nil, class: :in, rd: true], fn opts ->
      %Message{rd: opts[:rd], questions: [%Question{name: name, type: type, class: opts[:class]}]}
    end)
  end

  @doc false
  def query(client, message, opts) do
    request(client, opts, [timeout: nil], fn _ -> message end)
  end

  defp request(client, opts, defaults, build) do
    started = Transport.now()

    with {:ok, opts} <- Options.query(opts, defaults),
         {:ok, timeout, limit} <- call(client, :defaults, opts[:timeout] || 5_000),
         deadline = started + (opts[:timeout] || timeout),
         message = build.(opts),
         {:ok, bytes} <- prepare(message, limit),
         {:ok, frame} <- Wire.encode(bytes, limit) do
      submit(client, Map.take(message, [:questions, :opcode]), frame, deadline)
    end
  end

  defp prepare(message, limit) do
    case DNS.encode_query(message, limit) do
      {:ok, _} = success ->
        success

      {:error, reason}
      when reason in [
             :transfer,
             :unsupported_opcode,
             :unsupported_rdata,
             :signed_message,
             :edns_version
           ] ->
        {:error, Error.new(:unsupported, :encode, reason)}

      {:error, reason} ->
        {:error, Error.new(:invalid_query, :encode, reason)}
    end
  end

  defp submit(client, message, frame, deadline) do
    alias_ref = :erlang.alias()
    ref = make_ref()

    try do
      case call(client, {:admit, ref, alias_ref, deadline}, max(Transport.remaining(deadline), 1)) do
        {:ok, owner, worker} ->
          monitor = Process.monitor(owner)
          send(worker, {ref, message, frame})
          result = await(owner, monitor, ref, deadline)
          Process.demonitor(monitor, [:flush])
          result

        error ->
          error
      end
    after
      :erlang.unalias(alias_ref)

      receive do
        {^ref, _} -> :ok
      after
        0 -> :ok
      end
    end
  end

  defp await(owner, monitor, ref, deadline) do
    receive do
      {^ref, {:ok, _} = result} ->
        if Transport.remaining(deadline) > 0,
          do: result,
          else: {:error, Error.new(:timeout, :query, :deadline)}

      {^ref, result} ->
        result

      {:DOWN, ^monitor, :process, ^owner, _reason} ->
        {:error, Error.new(:closed, :query, :owner_down)}
    after
      Transport.remaining(deadline) + 500 ->
        send(owner, {:abandon, ref, self()})
        {:error, Error.new(:timeout, :query, :deadline)}
    end
  end

  @doc false
  def close(client) do
    _ = call(client, :close, 5_000)
    :ok
  end

  defp call(client, request, timeout) do
    GenServer.call(client, request, timeout)
  catch
    :exit, {:timeout, _} -> {:error, Error.new(:timeout, :admission, :deadline)}
    :exit, _ -> {:error, Error.new(:closed, :query, :owner_down)}
  end

  @impl true
  def init({config, creator}) do
    Process.flag(:trap_exit, true)
    owner_monitor = if creator, do: Process.monitor(creator)

    with {:ok, conn} <- dial(config), :ok <- watch(conn) do
      {:ok,
       %{
         conn: conn,
         config: config,
         creator: owner_monitor,
         pending: %{},
         monitors: %{},
         connector: nil,
         waiting: []
       }}
    else
      {:error, error} -> {:stop, error}
    end
  end

  defp dial(config) do
    started = Telemetry.now()
    host = config.bootstrap_ip || config.host

    result =
      with {:ok, conn} <- Quicx.connect(host, config.port, Options.client_transport(config)) do
        negotiated(conn)
      else
        {:error, reason} -> {:error, Transport.error(:connect, reason)}
      end

    Telemetry.stop(:connection, started, result, %{role: :client})
    result
  end

  defp negotiated(conn) do
    case Quicx.negotiated_protocol(conn) do
      {:ok, "doq"} ->
        {:ok, conn}

      _ ->
        _ = Quicx.close(conn, 2, "")
        {:error, Error.new(:alpn, :connect, :negotiation)}
    end
  end

  defp watch(conn) do
    case Quicx.setopts(conn, notify_close: true, active_streams: :once) do
      :ok ->
        :ok

      {:error, reason} ->
        # Quicx keeps a connection open until its owner closes it or exits.
        _ = Quicx.close(conn, 1, "")
        {:error, Transport.error(:connect, reason)}
    end
  end

  # Dials in a separate process so that the owner stays responsive.
  defp reconnect(%{connector: nil, config: config} = state) do
    owner = self()

    connector =
      spawn_link(fn ->
        result = with {:ok, conn} <- dial(config), do: hand_over(conn, owner)
        send(owner, {:connected, self(), result})
      end)

    %{state | connector: connector}
  end

  defp reconnect(state), do: state

  defp hand_over(conn, owner) do
    case Quicx.controlling_process(conn, owner) do
      :ok -> {:ok, conn}
      {:error, reason} -> {:error, Transport.error(:connect, reason)}
    end
  end

  @impl true
  def handle_call(:defaults, _from, state),
    do: {:reply, {:ok, state.config.timeout, state.config.max_payload}, state}

  def handle_call({:admit, _, _, _} = request, from, %{conn: nil} = state) do
    {waiting, expired} =
      Enum.split_with(state.waiting, fn {_, {_, _, _, due}, _} -> Transport.remaining(due) > 0 end)

    Enum.each(expired, &unwatch_waiting/1)

    if length(waiting) >= state.config.max_in_flight do
      error = Error.new(:overloaded, :admission, :client_capacity, 4)
      {:reply, {:error, error}, %{state | waiting: waiting}}
    else
      monitor = Process.monitor(elem(from, 0))
      {:noreply, reconnect(%{state | waiting: [{from, request, monitor} | waiting]})}
    end
  end

  def handle_call({:admit, _, _, _} = request, from, state) do
    {reply, state} = admit(request, from, state)
    {:reply, reply, state}
  end

  def handle_call(:close, _from, state) do
    state = shutdown(state, Error.new(:closed, :query, :administrative_close), 0)
    {:stop, :normal, :ok, state}
  end

  defp admit({:admit, ref, reply, deadline}, {caller, _}, state) do
    cond do
      Transport.remaining(deadline) == 0 ->
        {{:error, Error.new(:timeout, :admission, :deadline)}, state}

      map_size(state.pending) >= state.config.max_in_flight ->
        {{:error, Error.new(:overloaded, :admission, :client_capacity, 4)}, state}

      true ->
        owner = self()
        %{conn: conn, config: config} = state

        {worker, worker_monitor} =
          spawn_monitor(fn ->
            Transaction.run(owner, conn, ref, deadline, config)
          end)

        caller_monitor = Process.monitor(caller)

        entry = %{
          caller: caller,
          reply: reply,
          worker: worker,
          worker_monitor: worker_monitor,
          caller_monitor: caller_monitor
        }

        monitors =
          Map.merge(state.monitors, %{
            worker_monitor => {ref, :worker},
            caller_monitor => {ref, :caller}
          })

        state = %{state | pending: Map.put(state.pending, ref, entry), monitors: monitors}
        {{:ok, owner, worker}, state}
    end
  end

  @impl true
  def handle_info({:violation, ref, worker, error}, state) do
    if Map.has_key?(state.pending, ref) do
      disconnect(state, error, 2)
    else
      # Its connection is already closed, so the worker can release its stream.
      send(worker, {:doqx_cancel, error})
      {:noreply, state}
    end
  end

  def handle_info({:transaction, ref, result}, state),
    do: {:noreply, complete(state, ref, result)}

  def handle_info({:DOWN, monitor, :process, _, _}, %{creator: monitor} = state) do
    {:stop, :normal, shutdown(state, Error.new(:closed, :query, :creator_down), 0)}
  end

  def handle_info({:DOWN, monitor, :process, _, _}, state) do
    state =
      case state.monitors[monitor] do
        {ref, :caller} ->
          cancel(state.pending[ref])
          state

        {ref, :worker} ->
          complete(state, ref, {:error, Error.new(:internal, :query, :worker_down, 1)})

        nil ->
          # A caller that was still waiting for a reconnection gives up its place.
          %{state | waiting: List.keydelete(state.waiting, monitor, 2)}
      end

    {:noreply, state}
  end

  def handle_info({:abandon, ref, caller}, state) do
    case state.pending[ref] do
      %{caller: ^caller} = entry -> cancel(entry)
      _ -> :ok
    end

    {:noreply, state}
  end

  def handle_info({:quicx, conn, {:closed, reason}}, %{conn: conn} = state) do
    error =
      if reason == :timeout,
        do: Error.new(:closed, :query, :idle_timeout),
        else: Transport.error(:query, reason)

    disconnect(state, error, 0)
  end

  def handle_info({:quicx, conn, {:stream, _}}, %{conn: conn} = state) do
    disconnect(state, Error.protocol(:connect, :illegal_stream), 2)
  end

  def handle_info({:connected, connector, result}, %{connector: connector} = state) do
    state = %{state | connector: nil}

    with {:ok, conn} <- result, :ok <- watch(conn) do
      waiting = Enum.reverse(state.waiting)

      state =
        Enum.reduce(waiting, %{state | conn: conn, waiting: []}, fn entry, state ->
          {from, request, _} = entry
          unwatch_waiting(entry)
          {reply, state} = admit(request, from, state)
          GenServer.reply(from, reply)
          state
        end)

      {:noreply, state}
    else
      {:error, error} -> {:noreply, release_waiting(state, error)}
    end
  end

  def handle_info({:EXIT, connector, _}, %{connector: connector} = state)
      when connector != nil do
    error = Error.new(:internal, :connect, :connector_down, 1)
    {:noreply, release_waiting(%{state | connector: nil}, error)}
  end

  def handle_info(_message, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    _ = shutdown(state, Error.new(:closed, :query, :owner_down), 0)
    :ok
  end

  defp cancel(entry),
    do: send(entry.worker, {:doqx_cancel, Error.new(:cancelled, :query, :caller_down, 3)})

  # A supervised client outlives its connection. A standalone one ends with it.
  defp disconnect(%{creator: nil} = state, error, code),
    do: {:noreply, %{shutdown(state, error, code) | conn: nil}}

  defp disconnect(state, error, code), do: {:stop, :normal, shutdown(state, error, code)}

  defp shutdown(state, error, code) do
    if state.conn, do: Quicx.close(state.conn, code, "")
    if state.connector, do: Process.exit(state.connector, :kill)
    state = release_waiting(state, error)

    Enum.reduce(state.pending, state, fn {ref, entry}, acc ->
      send(entry.worker, {:doqx_cancel, error})
      complete(acc, ref, {:error, error})
    end)
  end

  defp release_waiting(state, error) do
    Enum.each(state.waiting, fn {from, _, _} = entry ->
      unwatch_waiting(entry)
      GenServer.reply(from, {:error, error})
    end)

    %{state | waiting: []}
  end

  defp unwatch_waiting({_, _, monitor}), do: Process.demonitor(monitor, [:flush])

  defp complete(state, ref, result) do
    case Map.pop(state.pending, ref) do
      {nil, _} ->
        state

      {entry, pending} ->
        Process.demonitor(entry.worker_monitor, [:flush])
        Process.demonitor(entry.caller_monitor, [:flush])
        send(entry.reply, {ref, result})

        %{
          state
          | pending: pending,
            monitors: Map.drop(state.monitors, [entry.worker_monitor, entry.caller_monitor])
        }
    end
  end
end
