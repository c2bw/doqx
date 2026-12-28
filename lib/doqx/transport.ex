defmodule Doqx.Transport do
  @moduledoc false

  alias Doqx.{Error, Wire}

  def now, do: System.monotonic_time(:millisecond)
  def remaining(deadline), do: max(deadline - now(), 0)

  def read_frame(stream, deadline, limit, fin_grace, owner_monitor) do
    with :ok <- Quicx.setopts(stream, active: :once) do
      read(stream, Wire.new(limit), deadline, fin_grace, owner_monitor)
    else
      {:error, reason} -> {:error, error(:read, reason)}
    end
  end

  defp read(stream, wire, deadline, grace, owner_monitor) do
    if remaining(deadline) == 0 do
      read_timeout(wire)
    else
      receive do
        {:doqx_cancel, error} ->
          {:error, error}

        {:DOWN, ^owner_monitor, :process, _, _} ->
          {:error, Error.new(:closed, :read, :owner_down)}

        {:quicx, ^stream, {:data, chunk}} ->
          case Wire.feed(wire, chunk) do
            {:ok, %{phase: :awaiting_fin} = pending} ->
              read(stream, pending, min(deadline, now() + grace), grace, owner_monitor)

            {:ok, pending} ->
              read(stream, pending, deadline, grace, owner_monitor)

            {:error, :local_message_limit} ->
              {:error, Error.new(:overloaded, :read, :message_size, 4)}

            {:error, reason} ->
              {:error, Error.protocol(:read, reason)}
          end

        {:quicx, ^stream, :passive} ->
          case Quicx.setopts(stream, active: :once) do
            :ok -> read(stream, wire, deadline, grace, owner_monitor)
            {:error, reason} -> {:error, error(:read, reason)}
          end

        {:quicx, ^stream, :finished} ->
          case Wire.eof(wire) do
            {:ok, bytes, _} -> {:ok, bytes}
            {:error, reason} -> {:error, Error.protocol(:read, reason)}
          end

        # Only the client arms notify_stop before reading.
        {:quicx, ^stream, {:stopped, _}} ->
          {:error, Error.protocol(:read, :peer_stop_sending)}

        {:quicx, ^stream, {:reset, code}} ->
          {:error, error(:read, {:reset, code})}

        {:quicx, ^stream, {:error, reason}} ->
          {:error, error(:read, reason)}
      after
        remaining(deadline) -> read_timeout(wire)
      end
    end
  end

  defp read_timeout(%{phase: :awaiting_fin}), do: {:error, Error.protocol(:read, :missing_fin)}
  defp read_timeout(_), do: {:error, Error.new(:timeout, :read, :deadline)}

  # Hold the stream resource until the connection owner has closed the
  # connection, so native stream cleanup cannot get ahead of CONNECTION_CLOSE.
  def release_after_close(stream, owner_monitor) do
    receive do
      {:doqx_cancel, %Error{kind: kind}} when kind != :cancelled -> :ok
      {:DOWN, ^owner_monitor, :process, _, _} -> :ok
    end

    _ = Quicx.close(stream)
    :ok
  end

  def error(stage, :timeout), do: Error.new(:timeout, stage, :deadline)
  def error(stage, :queue_full), do: Error.new(:overloaded, stage, :native_queue, 4)
  def error(stage, :closed), do: Error.new(:closed, stage, :connection_closed)
  def error(stage, {:peer_closed, 2}), do: Error.protocol(stage, :peer_closed)

  def error(stage, {:peer_closed, code}),
    do: Error.new(:closed, stage, :peer_closed, Error.peer_code(code, [0, 1, 4, 5]))

  def error(stage, {:peer_closed, code, _}), do: error(stage, {:peer_closed, code})

  def error(stage, {:reset, code}),
    do: Error.new(:transport, stage, :peer_reset, Error.peer_code(code, [0, 1, 3, 5]))

  def error(stage, {:tls, :no_application_protocol}), do: Error.new(:alpn, stage, :negotiation)
  def error(stage, {:tls, detail}), do: Error.new(:tls, stage, detail)
  def error(stage, :dns), do: Error.new(:transport, stage, :host_lookup_failed)
  def error(stage, {:partial, _, reason}), do: error(stage, reason)
  def error(stage, reason) when is_atom(reason), do: Error.new(:transport, stage, reason)
  def error(stage, _), do: Error.new(:transport, stage, :quic_failure)
end
