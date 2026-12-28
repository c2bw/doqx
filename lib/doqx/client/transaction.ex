defmodule Doqx.Client.Transaction do
  @moduledoc false

  alias Doqx.{DNS, Error, Telemetry, Transport}

  def run(owner, conn, ref, deadline, config) do
    monitor = Process.monitor(owner)
    started = Telemetry.now()

    {result, bytes} =
      receive do
        {^ref, message, frame} ->
          {transact(conn, message, frame, deadline, config, monitor), IO.iodata_length(frame) - 2}

        {:doqx_cancel, error} ->
          {{:error, error}, 0}

        {:DOWN, ^monitor, :process, _, _} ->
          {{:error, Error.new(:closed, :admission, :owner_down)}, 0}
      after
        Transport.remaining(deadline) -> {{:error, Error.new(:timeout, :admission, :deadline)}, 0}
      end

    # Report protocol violations before invoking external telemetry handlers.
    result = report(owner, ref, monitor, result)
    Telemetry.stop(:query, started, result, %{role: :client}, bytes)
  end

  defp report(owner, ref, monitor, {:fatal, stream, {:error, error} = result}) do
    send(owner, {:violation, ref, self(), error})
    Transport.release_after_close(stream, monitor)
    result
  end

  defp report(owner, ref, _monitor, result) do
    send(owner, {:transaction, ref, result})
    result
  end

  defp transact(conn, message, frame, deadline, config, monitor) do
    with {:ok, stream} <- open(conn, deadline, monitor) do
      case write(stream, frame, deadline, monitor) do
        :ok ->
          result =
            with :ok <- verify_delivery(stream, deadline, monitor),
                 {:ok, bytes} <-
                   Transport.read_frame(
                     stream,
                     deadline,
                     config.max_payload,
                     config.fin_grace,
                     monitor
                   ) do
              response(bytes, message)
            end

          abandon(stream, result, true)

        {:error, _} = result ->
          abandon(stream, result, false)

        {:interrupted, write_ref, error} ->
          abandon_write(stream, write_ref, error)
      end
    end
  end

  defp open(conn, deadline, monitor) do
    with :ok <- interrupted(monitor) do
      case Transport.remaining(deadline) do
        0 ->
          {:error, Transport.error(:open, :timeout)}

        left ->
          case Quicx.open_stream(conn, :bidi, min(left, 25)) do
            {:ok, _} = success -> success
            {:error, :timeout} -> open(conn, deadline, monitor)
            {:error, reason} -> {:error, Transport.error(:open, reason)}
          end
      end
    end
  end

  defp write(stream, frame, deadline, monitor) do
    with :ok <- interrupted(monitor),
         timeout when timeout > 0 <- Transport.remaining(deadline),
         :ok <- Quicx.setopts(stream, notify_stop: true),
         {:ok, ref} <- Quicx.send_async(stream, frame, fin: true, timeout: timeout) do
      receive do
        {:quicx_reply, ^ref, :ok} ->
          :ok

        {:quicx_reply, ^ref, {:error, reason}} ->
          {:error, write_error(reason)}

        {:doqx_cancel, error} ->
          {:interrupted, ref, error}

        {:DOWN, ^monitor, :process, _, _} ->
          {:interrupted, ref, Error.new(:closed, :write, :owner_down)}
      after
        Transport.remaining(deadline) -> {:interrupted, ref, Transport.error(:write, :timeout)}
      end
    else
      0 -> {:error, Transport.error(:write, :timeout)}
      {:error, %Error{}} = error -> error
      {:error, reason} -> {:error, write_error(reason)}
    end
  end

  defp abandon_write(stream, ref, %Error{kind: kind} = error)
       when kind in [:cancelled, :timeout] do
    _ = Quicx.stop_sending(stream, 3)

    case completion(ref, 0) do
      :ok ->
        :ok

      {:error, _} ->
        _ = Quicx.reset(stream, 3)

      :pending ->
        _ = Quicx.reset(stream, 3)
        _ = completion(ref, 50)
    end

    {:error, error}
  end

  defp abandon_write(_stream, ref, error) do
    _ = completion(ref, 50)
    {:error, error}
  end

  defp completion(ref, timeout) do
    receive do
      {:quicx_reply, ^ref, result} -> result
    after
      timeout -> :pending
    end
  end

  defp write_error({:partial, _, reason}), do: write_error(reason)
  defp write_error({:stopped, _}), do: Error.protocol(:write, :peer_stop_sending)
  defp write_error(reason), do: Transport.error(:write, reason)

  defp verify_delivery(stream, deadline, monitor) do
    with :ok <- interrupted(monitor) do
      case Transport.remaining(deadline) do
        0 ->
          {:error, Transport.error(:read, :timeout)}

        left ->
          case Quicx.wait_delivered(stream, min(left, 25)) do
            :ok -> :ok
            {:error, :timeout} -> verify_delivery(stream, deadline, monitor)
            {:error, reason} -> {:error, write_error(reason)}
          end
      end
    end
  end

  defp response(bytes, request) do
    with {:ok, message} <- DNS.decode(bytes),
         :ok <- DNS.response_profile(message, request) do
      {:ok, message}
    else
      {:error, reason} when reason in [:nonzero_id, :edns_keepalive, :response_mismatch] ->
        {:error, Error.protocol(:decode, reason)}

      # DNS content this codec cannot represent says nothing about the connection,
      # so sibling queries continue.
      {:error, reason} ->
        {:error, Error.new(:unsupported, :decode, reason)}
    end
  end

  defp abandon(stream, {:error, %Error{kind: :protocol}} = result, _),
    do: {:fatal, stream, result}

  defp abandon(_stream, {:error, %Error{kind: :closed}} = result, _), do: result

  defp abandon(stream, {:error, %Error{kind: kind}} = result, finished?) do
    code = if kind in [:timeout, :cancelled], do: 3, else: 1
    _ = Quicx.stop_sending(stream, code)
    if not finished?, do: Quicx.reset(stream, code)
    result
  end

  defp abandon(_stream, result, _), do: result

  defp interrupted(monitor) do
    receive do
      {:doqx_cancel, error} -> {:error, error}
      {:DOWN, ^monitor, :process, _, _} -> {:error, Error.new(:closed, :query, :owner_down)}
    after
      0 -> :ok
    end
  end
end
