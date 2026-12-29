defmodule Doqx.Listener do
  @moduledoc """
  A supervised DoQ listener. Requires `:certfile`, `:keyfile` and
  `:handler` (a `{module, state}` pair). Defaults to loopback UDP port 853.
  Use port 0 for an ephemeral bind and discover it with `sockname/1`. Call
  `reload_certs/1` after renewing the certificate.

  Every host that can reach the port can connect, unless you set `:accept` to a
  `{module, state}` pair that turns peers away. See `Doqx.Acceptor`.
  """
  use GenServer
  alias Doqx.{Options, Transport}
  alias Doqx.Server.{Admission, Connection}

  @doc "Validates options and starts the listener."
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    with {:ok, config} <- Options.listener(opts) do
      GenServer.start_link(__MODULE__, config, Options.named_options(config.name))
    end
  end

  @doc false
  def child_spec(opts) do
    drain = opts[:drain_timeout]
    drain = if drain in 1..300_000, do: drain, else: 5_000

    %{
      id: opts[:name] || {__MODULE__, make_ref()},
      start: {__MODULE__, :start_link, [opts]},
      shutdown: drain + 6_000
    }
  end

  @doc "Returns the listener's bound address and UDP port."
  @spec sockname(GenServer.server()) ::
          {:ok, {:inet.ip_address(), :inet.port_number()}} | {:error, Doqx.Error.t()}
  def sockname(listener) do
    GenServer.call(listener, :sockname)
  catch
    :exit, _ -> {:error, Transport.error(:listen, :closed)}
  end

  @doc """
  Reads the configured `:certfile` and `:keyfile` again and uses them for new
  connections. Existing connections continue undisturbed.

  If the files are unreadable, invalid or do not match each other, returns an error
  and keeps using the current certificate.
  """
  @spec reload_certs(GenServer.server()) :: :ok | {:error, Doqx.Error.t()}
  def reload_certs(listener) do
    {quicx, files} = GenServer.call(listener, :certs)

    with {:error, reason} <- Quicx.Listener.reload_certs(quicx, files),
         do: {:error, Transport.error(:reload, reason)}
  catch
    :exit, _ -> {:error, Transport.error(:reload, :closed)}
  end

  @typedoc """
  Handshakes since the listener started: `:completed`, `:failed`, `:timed_out`,
  `:refused` (no room for more pending handshakes) and `:retried` (asked to validate
  their address). `:pending` is the number of handshakes in progress or waiting to be
  accepted now, and `:connections` the number of open connections. With `:accept`,
  that includes any that are just being turned away.
  """
  @type stats :: %{
          completed: non_neg_integer(),
          failed: non_neg_integer(),
          timed_out: non_neg_integer(),
          refused: non_neg_integer(),
          retried: non_neg_integer(),
          pending: non_neg_integer(),
          connections: non_neg_integer()
        }

  @doc "Returns the handshake and connection counts of the listener."
  @spec stats(GenServer.server()) :: {:ok, stats()} | {:error, Doqx.Error.t()}
  def stats(listener) do
    {quicx, _files} = GenServer.call(listener, :certs)

    with {:error, reason} <- Quicx.Listener.stats(quicx),
         do: {:error, Transport.error(:stats, reason)}
  catch
    :exit, _ -> {:error, Transport.error(:stats, :closed)}
  end

  @impl true
  def init(config) do
    Process.flag(:trap_exit, true)
    {:ok, admission} = Admission.start_link(config.max_global)
    {connections, max_connections} = connection_limit(config)

    case Quicx.Listener.start_link(
           port: config.port,
           transport: Options.listener_transport(config),
           handler: Connection,
           handler_arg: {config, admission, connections},
           max_connections: max_connections,
           early_data: false,
           stats_interval: nil,
           shutdown_timeout: config.drain_timeout,
           drain_timeout: config.drain_timeout,
           close_codes: [normal: 0, crashed: 1, full: 4, shutdown: 0]
         ) do
      {:ok, listener} ->
        {:ok,
         %{
           listener: listener,
           admission: admission,
           connections: connections,
           drain: config.drain_timeout,
           certs: [certfile: config.certfile, keyfile: config.keyfile]
         }}

      {:error, :bind} ->
        {:stop, Transport.error(:listen, bind_error(config))}

      {:error, reason} ->
        {:stop, Transport.error(:listen, reason)}
    end
  end

  @impl true
  def handle_call(:sockname, _from, state) do
    {:reply, Quicx.Listener.sockname(state.listener), state}
  end

  def handle_call(:certs, _from, state), do: {:reply, {state.listener, state.certs}, state}

  @impl true
  def handle_info({:EXIT, pid, _}, state)
      when pid in [state.listener, state.admission, state.connections],
      do: {:stop, :listener_child_down, state}

  def handle_info(_message, state), do: {:noreply, state}

  # Quicx counts a connection before anything can reject it. With an acceptor, Doqx
  # counts the accepted ones itself, and Quicx has room for others to be turned away.
  defp connection_limit(%{accept: nil, max_connections: max}), do: {nil, max}

  defp connection_limit(%{max_connections: max, max_pending_handshakes: extra}) do
    {:ok, connections} = Admission.start_link(max)
    {connections, min(max + extra, 100_000)}
  end

  # Quicx does not say why binding failed, so ask the system.
  defp bind_error(%{ip: ip, port: port}) do
    family = if tuple_size(ip) == 8, do: :inet6, else: :inet

    case :gen_udp.open(port, [family, ip: ip]) do
      {:ok, socket} ->
        :gen_udp.close(socket)
        :bind

      {:error, reason} ->
        reason
    end
  end

  @impl true
  def terminate(_reason, state) do
    stop(state.listener, state.drain + 5_000)
    stop(state.admission, 500)
    if state.connections, do: stop(state.connections, 500)
  end

  defp stop(pid, timeout) do
    GenServer.stop(pid, :shutdown, timeout)
  catch
    :exit, _ -> :ok
  end
end
