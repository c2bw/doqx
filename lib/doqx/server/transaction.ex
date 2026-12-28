defmodule Doqx.Server.Transaction do
  @moduledoc false

  require Logger

  alias Doqx.{DNS, Error, Message, Telemetry, Transport, Wire}

  def run(owner, config, peer) do
    Process.flag(:trap_exit, true)
    monitor = Process.monitor(owner)

    receive do
      {:doqx_stream, stream} ->
        started = Telemetry.now()
        {result, bytes} = transact(owner, monitor, stream, config, peer)
        Telemetry.stop(:query, started, result, %{role: :server}, bytes)

      {:DOWN, ^monitor, :process, _, _} ->
        :ok
    after
      config.read_timeout -> :ok
    end
  end

  defp transact(owner, monitor, stream, config, peer) do
    deadline = Transport.now() + config.read_timeout

    case Transport.read_frame(stream, deadline, config.max_payload, config.fin_grace, monitor) do
      {:ok, bytes} ->
        result = serve(bytes, stream, config, peer, monitor)
        finish(result, owner, monitor, stream)
        {result, byte_size(bytes)}

      {:error, _} = error ->
        finish(error, owner, monitor, stream)
        {error, 0}
    end
  end

  defp serve(bytes, stream, config, peer, monitor) do
    case DNS.decode_request(bytes) do
      {:ok, request} ->
        with {:ok, reply} <- reply(request, stream, config, peer, monitor) do
          send_reply(stream, reply, request, config)
        end

      {:reject, header, rcode} ->
        send_reply(stream, Message.reply(header, rcode: rcode), header, config)

      {:error, reason} when reason in [:nonzero_id, :edns_keepalive, :unexpected_response] ->
        {:error, Error.protocol(:decode, reason)}

      {:error, reason} ->
        {:error, Error.new(:unsupported, :decode, reason, 1)}
    end
  end

  defp send_reply(stream, reply, request, config) do
    with {:ok, frame} <- frame(reply, request, config.max_payload) do
      case Quicx.send(stream, frame, fin: true, timeout: config.write_timeout) do
        :ok -> {:ok, :responded}
        {:error, {:stopped, _}} -> cancelled()
        {:error, {:partial, _, {:stopped, _}}} -> cancelled()
        {:error, reason} -> {:error, Transport.error(:write, reason)}
      end
    end
  end

  defp reply(request, stream, config, peer, monitor) do
    case DNS.query_profile(request) do
      :ok ->
        with :ok <- watch_stop(stream), do: invoke(request, stream, config, peer, monitor)

      {:error, :unexpected_response} ->
        {:error, Error.protocol(:decode, :unexpected_response)}

      {:error, :unsupported_opcode} ->
        {:ok, dns_error(request, :notimp)}

      {:error, :transfer} ->
        {:ok, Message.reply(request, rcode: :refused)}

      {:error, :edns_version} ->
        {:ok, Message.reply(request, rcode: :badvers)}

      {:error, _} ->
        {:ok, dns_error(request, :formerr)}
    end
  end

  # Lets await_handler/5 cancel the handler when the client stops reading.
  defp watch_stop(stream) do
    case Quicx.setopts(stream, notify_stop: true) do
      :ok -> :ok
      {:error, reason} -> {:error, Transport.error(:handler, reason)}
    end
  end

  defp dns_error(%{questions: [_]} = request, code), do: Message.reply(request, rcode: code)
  defp dns_error(request, code), do: Message.reply(%{request | questions: []}, rcode: code)

  defp invoke(request, stream, config, peer, owner_monitor) do
    parent = self()
    ref = make_ref()
    started = Telemetry.now()
    deadline = Transport.now() + config.handler_timeout
    context = %{request_ref: ref, deadline: deadline, peer: peer}
    {module, state} = config.handler

    {handler, monitor} =
      :erlang.spawn_opt(
        fn ->
          # Isolate callback stack traces and error terms from the listener and logs.
          result =
            try do
              case module.handle_query(request, context, state) do
                {:ok, %Message{} = reply} ->
                  {:ok, reply}

                {:error, rcode} ->
                  {:ok, Message.reply(request, rcode: rcode)}

                _ ->
                  Logger.error("Doqx handler #{inspect(module)} returned an invalid value")
                  {:error, Error.new(:internal, :handler, :invalid_return)}
              end
            catch
              kind, reason ->
                log_failure(module, kind, reason, __STACKTRACE__)
                {:error, Error.new(:internal, :handler, :callback_failure)}
            end

          send(parent, {ref, result})
        end,
        [:link, :monitor]
      )

    result =
      case await_handler(stream, ref, monitor, owner_monitor, deadline) do
        :handler_down ->
          Logger.error("Doqx handler #{inspect(module)} was killed")
          {:error, Error.new(:internal, :handler, :callback_failure)}

        result ->
          result
      end

    may_stop(handler)
    Process.demonitor(monitor, [:flush])
    Telemetry.stop(:handler, started, result, %{role: :server})

    case result do
      {:error, %Error{stage: :handler, kind: kind}} when kind in [:timeout, :internal] ->
        {:ok, Message.reply(request, rcode: :servfail)}

      _ ->
        result
    end
  end

  defp await_handler(stream, ref, monitor, owner_monitor, deadline) do
    receive do
      {:doqx_cancel, error} ->
        {:error, error}

      {:DOWN, ^owner_monitor, :process, _, _} ->
        {:error, Error.new(:closed, :handler, :owner_down)}

      {:quicx, ^stream, {:stopped, _}} ->
        cancelled()

      {:DOWN, ^monitor, :process, _, _} ->
        :handler_down

      {^ref, result} ->
        result
    after
      Transport.remaining(deadline) -> {:error, Error.new(:timeout, :handler, :deadline)}
    end
  end

  # Exception messages, exit reasons and arguments can contain query data, so log
  # only what failed and where.
  defp log_failure(module, kind, reason, stacktrace) do
    failure =
      case kind do
        :error -> "raised #{inspect(Exception.normalize(:error, reason, stacktrace).__struct__)}"
        :exit -> "exited"
        :throw -> "threw a value"
      end

    stacktrace =
      Enum.map(stacktrace, fn
        {m, f, args, location} when is_list(args) -> {m, f, length(args), location}
        entry -> entry
      end)

    Logger.error([
      "Doqx handler #{inspect(module)} #{failure}\n",
      Exception.format_stacktrace(stacktrace)
    ])
  end

  defp may_stop(pid) do
    Process.unlink(pid)
    Process.exit(pid, :kill)
  end

  defp cancelled, do: {:error, Error.new(:cancelled, :write, :peer_stop_sending, 3)}

  defp frame(response, request, limit) do
    case DNS.encode_response(response, request, limit) do
      {:ok, bytes} ->
        Wire.encode(bytes, limit)

      {:error, _} ->
        fallback = Message.reply(request, rcode: :servfail)

        with {:ok, bytes} <- DNS.encode_response(fallback, request, limit) do
          Wire.encode(bytes, limit)
        else
          {:error, _} -> {:error, Error.new(:internal, :encode, :response_encoding, 1)}
        end
    end
  end

  defp finish({:error, %Error{kind: :protocol} = error}, owner, monitor, stream) do
    send(owner, {:doqx_abort_connection, self(), error, 2})
    Transport.release_after_close(stream, monitor)
  end

  defp finish({:error, %Error{kind: kind, stage: :read} = error}, owner, monitor, stream)
       when kind in [:timeout, :overloaded] do
    # Releasing an unread receive half in Quicx would send STOP_SENDING.
    code = if kind == :overloaded, do: 4, else: 0
    send(owner, {:doqx_abort_connection, self(), error, code})
    Transport.release_after_close(stream, monitor)
  end

  defp finish({:error, %Error{kind: kind, reason: reason}}, _owner, _monitor, stream)
       when kind not in [:closed, :cancelled] do
    code = if reason == :peer_reset, do: 0, else: 1
    _ = Quicx.reset(stream, code)
  end

  defp finish(_, _, _, _), do: :ok
end
