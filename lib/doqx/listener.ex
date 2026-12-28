defmodule Doqx.Listener do
  @moduledoc """
  A supervised DoQ listener. Requires `:certfile`, `:keyfile` and
  `:handler` (a `{module, state}` pair). Defaults to loopback UDP port 853.
  Use port 0 for an ephemeral bind and discover it with `sockname/1`.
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

  @impl true
  def init(config) do
    Process.flag(:trap_exit, true)
    {:ok, admission} = Admission.start_link(config.max_global)

    case Quicx.Listener.start_link(
           port: config.port,
           transport: Options.listener_transport(config),
           handler: Connection,
           handler_arg: {config, admission},
           max_connections: config.max_connections,
           early_data: false,
           stats_interval: nil,
           shutdown_timeout: config.drain_timeout,
           drain_timeout: config.drain_timeout,
           close_codes: [normal: 0, crashed: 1, full: 4, shutdown: 0]
         ) do
      {:ok, listener} ->
        {:ok, %{listener: listener, admission: admission, drain: config.drain_timeout}}

      {:error, reason} ->
        {:stop, Transport.error(:listen, reason)}
    end
  end

  @impl true
  def handle_call(:sockname, _from, state) do
    {:reply, Quicx.Listener.sockname(state.listener), state}
  end

  @impl true
  def handle_info({:EXIT, pid, _}, state) when pid == state.listener or pid == state.admission,
    do: {:stop, :listener_child_down, state}

  def handle_info(_message, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    stop(state.listener, state.drain + 5_000)
    stop(state.admission, 500)
  end

  defp stop(pid, timeout) do
    GenServer.stop(pid, :shutdown, timeout)
  catch
    :exit, _ -> :ok
  end
end
