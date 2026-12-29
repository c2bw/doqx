defmodule Doqx.Server.Connection do
  @moduledoc false
  @behaviour Quicx.Listener

  alias Doqx.{Error, Telemetry, Transport}
  alias Doqx.Server.{Admission, Callback, Transaction}

  @impl true
  def handle_connection(conn, {config, admission, connections}) do
    started = Telemetry.now()

    with {:ok, "doq"} <- Quicx.negotiated_protocol(conn),
         peer = peer(conn),
         :ok <- admit(config.accept, peer),
         :ok <- claim(connections),
         :ok <- Quicx.setopts(conn, active_streams: :once, notify_close: true) do
      run(conn, %{
        config: config,
        admission: admission,
        peer: peer,
        workers: %{},
        draining: false,
        late_stream: nil
      })
    else
      :reject ->
        _ = Quicx.close(conn, 5, "")
        :rejected

      :full ->
        _ = Quicx.close(conn, 4, "server full")
        {:error, Error.new(:overloaded, :accept, :server_capacity, 4)}

      _ ->
        _ = Quicx.close(conn, 2, "")
        {:error, Error.new(:alpn, :connect, :negotiation)}
    end
    |> then(&Telemetry.stop(:connection, started, &1, %{role: :server}))
  end

  defp peer(conn) do
    case Quicx.peername(conn) do
      {:ok, address} -> address
      _ -> nil
    end
  end

  # Runs in this process, as Doqx.Acceptor promises. Anything but :ok rejects.
  defp admit(nil, _peer), do: :ok

  defp admit({module, state}, peer) do
    case module.accept(peer, state) do
      result when result in [:ok, :reject] ->
        result

      _ ->
        Callback.log_invalid(:acceptor, module)
        :reject
    end
  catch
    kind, reason ->
      Callback.log_failure(:acceptor, module, kind, reason, __STACKTRACE__)
      :reject
  end

  defp claim(nil), do: :ok
  defp claim(connections), do: Admission.claim(connections, self())

  defp run(conn, %{draining: true, workers: workers, late_stream: %Quicx.Stream{} = late} = state)
       when map_size(workers) == 0 do
    _ = Quicx.drain(conn, state.config.drain_timeout)
    _ = Quicx.close(conn, 0, "")
    _ = Quicx.close(late)
    {:ok, :drained}
  end

  defp run(_conn, %{draining: true, workers: workers}) when map_size(workers) == 0,
    do: {:ok, :drained}

  defp run(conn, state) do
    receive do
      {:quicx, ^conn, {:stream, stream}} ->
        accept(conn, stream, state)

      {:quicx, ^conn, :streams_passive} when not state.draining ->
        case Quicx.setopts(conn, active_streams: :once) do
          :ok -> run(conn, state)
          {:error, :closed} -> run(conn, %{state | draining: true})
          {:error, reason} -> stop(conn, state, Transport.error(:accept, reason), 1)
        end

      {:quicx, ^conn, {:error, :closed}} ->
        run(conn, %{state | draining: true})

      {:quicx, ^conn, {:error, reason}} ->
        stop(conn, state, Transport.error(:accept, reason), 1)

      {:quicx, ^conn, {:closed, reason}} ->
        stop(conn, state, Transport.error(:accept, reason), nil)

      {:DOWN, monitor, :process, _, _} ->
        run(conn, %{state | workers: Map.delete(state.workers, monitor)})

      {:doqx_abort_connection, worker, %Error{} = error, code} ->
        if worker in Map.values(state.workers),
          do: stop(conn, state, error, code),
          else: run(conn, state)

      _ ->
        run(conn, state)
    end
  end

  defp accept(conn, %{direction: direction, initiator: initiator} = stream, state)
       when direction != :bidi or initiator != :client,
       do: stop(conn, state, Error.protocol(:accept, :illegal_stream), 2, stream)

  # An already delivered stream can race endpoint shutdown. Hold it until the
  # connection returns and closes to avoid STOP_SENDING on the unread stream.
  defp accept(conn, stream, %{draining: true} = state),
    do: run(conn, %{state | late_stream: stream})

  defp accept(conn, stream, state) when map_size(state.workers) >= state.config.max_in_flight,
    do: overloaded(conn, state, stream)

  defp accept(conn, stream, state) do
    owner = self()
    %{config: config, peer: peer} = state
    {worker, monitor} = spawn_monitor(fn -> Transaction.run(owner, config, peer) end)

    case Admission.claim(state.admission, worker) do
      :ok ->
        case Quicx.controlling_process(stream, worker) do
          :ok ->
            send(worker, {:doqx_stream, stream})
            run(conn, %{state | workers: Map.put(state.workers, monitor, worker)})

          {:error, _} ->
            Process.exit(worker, :kill)
            stop(conn, state, Error.new(:internal, :accept, :stream_handoff, 1), 1, stream)
        end

      :full ->
        Process.exit(worker, :kill)
        overloaded(conn, state, stream)
    end
  end

  defp overloaded(conn, state, stream),
    do: stop(conn, state, Error.new(:overloaded, :accept, :server_capacity, 4), 4, stream)

  defp stop(conn, state, error, code, stream \\ nil) do
    if code != nil, do: Quicx.close(conn, code, "")
    if state.late_stream, do: Quicx.close(state.late_stream)
    if stream, do: Quicx.close(stream)
    Enum.each(state.workers, fn {_monitor, worker} -> send(worker, {:doqx_cancel, error}) end)
    {:error, error}
  end
end
