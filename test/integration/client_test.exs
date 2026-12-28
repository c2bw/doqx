defmodule Doqx.ClientTest do
  use ExUnit.Case, async: true

  alias Doqx.{Error, Message}
  alias Doqx.TestPeer, as: Peer

  setup_all do
    Doqx.TestCertificates.create()
  end

  test "T02 reuses authenticated connection, correlates reversed replies, and waits for separate FIN",
       ctx do
    test = self()

    client =
      connect(ctx, fn conn ->
        {:ok, a} = Quicx.accept_stream(conn)
        {first, wire} = Peer.read!(a)
        send(test, {:query_on, a.id, first, byte_size(wire)})
        {:ok, b} = Quicx.accept_stream(conn)
        {second, _} = Peer.read!(b)
        :ok = Quicx.send(b, Peer.answer(second, {192, 0, 2, 2}))
        send(test, :second_body)
        receive do: (:finish_second -> :ok)
        :ok = Quicx.finish(b)
        receive do: (:finish_first -> :ok)
        :ok = Quicx.send(a, Peer.answer(first, {192, 0, 2, 1}), fin: true)
        send(test, {:closed, Quicx.wait_closed(conn)})
      end)

    first = Task.async(fn -> Doqx.resolve(client, "First.test", :a) end)
    assert_receive {:query_on, 0, %{id: 0, questions: [%{name: "First.test."}]}, 128}, 1_000

    # The peer owns both handles. Relay barriers through the test via its handler PID.
    second = Task.async(fn -> Doqx.resolve(client, "second.test", :a) end)
    assert_receive :second_body, 1_000
    refute Task.yield(second, 0)
    peer = peer_pid()
    send(peer, :finish_second)
    assert {:ok, %Message{answers: [%{data: {192, 0, 2, 2}}]}} = Task.await(second)
    refute Task.yield(first, 0)
    send(peer, :finish_first)
    assert {:ok, %Message{answers: [%{data: {192, 0, 2, 1}}]}} = Task.await(first)
    assert :ok = Doqx.close(client)
    assert :ok = Doqx.close(client)
    assert_receive {:closed, {:ok, {:peer_closed, 0, ""}}}, 1_000
  end

  test "T03 timeout and caller death issue STOP_SENDING and leave the connection reusable", ctx do
    test = self()

    client =
      connect(ctx, fn conn ->
        for id <- [0, 4] do
          {:ok, stream} = Quicx.accept_stream(conn)
          {_, _} = Peer.read!(stream)
          send(test, {:waiting, id})
          send(test, {:stopped, id, Quicx.wait_delivered(stream, 2_000)})
        end

        {:ok, stream} = Quicx.accept_stream(conn)
        {query, _} = Peer.read!(stream)
        :ok = Quicx.send(stream, Peer.answer(query, {192, 0, 2, 3}), fin: true)
        Quicx.wait_closed(conn)
      end)

    timed = Task.async(fn -> Doqx.resolve(client, "timeout.test", :a, timeout: 500) end)
    assert_receive {:waiting, 0}, 1_000
    assert {:error, %Error{kind: :timeout}} = Task.await(timed)
    assert_receive {:stopped, 0, {:error, {:stopped, 3}}}, 1_000

    pid = spawn(fn -> Doqx.resolve(client, "caller.test", :a) end)
    assert_receive {:waiting, 4}, 1_000
    Process.exit(pid, :kill)
    assert_receive {:stopped, 4, {:error, {:stopped, 3}}}, 1_000

    assert {:ok, %Message{answers: [%{data: {192, 0, 2, 3}}]}} =
             Doqx.resolve(client, "good.test", :a)

    assert :ok = Doqx.close(client)
  end

  test "T03 caller death racing a final response does not misdeliver the next result", ctx do
    test = self()

    client =
      connect(ctx, fn conn ->
        {:ok, stream} = Quicx.accept_stream(conn)
        {query, _} = Peer.read!(stream)
        send(test, :ready_to_finish)
        receive do: (:finish -> :ok)
        result = Quicx.send(stream, Peer.answer(query, {192, 0, 2, 1}), fin: true)
        send(test, {:final_write, result})
        {:ok, next} = Quicx.accept_stream(conn)
        {query, _} = Peer.read!(next)
        :ok = Quicx.send(next, Peer.answer(query, {192, 0, 2, 2}), fin: true)
        Quicx.wait_closed(conn)
      end)

    caller = spawn(fn -> Doqx.resolve(client, "racing.test", :a) end)
    assert_receive :ready_to_finish, 1_000
    ref = Process.monitor(caller)
    Process.exit(caller, :kill)
    send(peer_pid(), :finish)
    assert_receive {:DOWN, ^ref, :process, ^caller, :killed}, 1_000
    assert_receive {:final_write, result}, 1_000

    assert result == :ok or result == {:error, {:stopped, 3}} or
             match?({:error, {:partial, _, {:stopped, 3}}}, result)

    assert {:ok, %{answers: [%{name: "next.test.", data: {192, 0, 2, 2}}]}} =
             Doqx.resolve(client, "next.test", :a)

    assert :ok = Doqx.close(client)
  end

  test "T04 a peer reset abandons one query and owner death releases waiters", ctx do
    test = self()

    client =
      connect(ctx, fn conn ->
        {:ok, stream} = Quicx.accept_stream(conn)
        Peer.read!(stream)
        :ok = Quicx.reset(stream, 1)
        {:ok, next} = Quicx.accept_stream(conn)
        Peer.read!(next)
        send(test, :pending)
        Quicx.wait_closed(conn)
        _ = Quicx.close(next)
      end)

    assert {:error, %Error{kind: :transport, reason: :peer_reset, code: 1}} =
             Doqx.resolve(client, "first.test", :a)

    pending = Task.async(fn -> Doqx.resolve(client, "pending.test", :a) end)
    assert_receive :pending, 1_000
    Process.exit(client, :kill)
    assert {:error, %Error{kind: :closed}} = Task.await(pending)
  end

  test "T05 extra response bytes close the connection and release sibling queries", ctx do
    test = self()

    client =
      connect(ctx, fn conn ->
        {:ok, stream} = Quicx.accept_stream(conn)
        {query, _} = Peer.read!(stream)
        send(test, :first_pending)
        {:ok, sibling} = Quicx.accept_stream(conn)
        Peer.read!(sibling)
        answer = Peer.answer(query, {192, 0, 2, 1})
        :ok = Quicx.send(stream, [answer, answer], fin: true)
        send(test, {:closed, Quicx.wait_closed(conn)})
        # Dropping an unfinished stream would reset it before the connection closes.
        _ = Quicx.close(sibling)
      end)

    first = Task.async(fn -> Doqx.resolve(client, "first.test", :a) end)
    assert_receive :first_pending, 1_000
    second = Task.async(fn -> Doqx.resolve(client, "second.test", :a) end)
    assert {:error, %Error{kind: :protocol, reason: :surplus_bytes}} = Task.await(first)
    assert {:error, %Error{kind: :protocol}} = Task.await(second)
    assert_receive {:closed, {:ok, {:peer_closed, 2, ""}}}, 1_000
  end

  test "T04 an undecodable response fails only its own query", ctx do
    client =
      connect(ctx, fn conn ->
        {:ok, stream} = Quicx.accept_stream(conn)
        {query, _} = Peer.read!(stream)
        {:ok, sibling} = Quicx.accept_stream(conn)
        {other, _} = Peer.read!(sibling)

        {:ok, <<head::binary-size(6), 0::16, rest::binary>>} =
          Doqx.DNS.Codec.encode(Message.reply(query))

        # An A record with three address bytes.
        bad = <<head::binary, 1::16, rest::binary, 0, 1::16, 1::16, 0::32, 3::16, 1, 2, 3>>
        {:ok, frame} = Doqx.Wire.encode(bad)
        :ok = Quicx.send(stream, frame, fin: true)
        receive do: (:answer_sibling -> :ok)
        :ok = Quicx.send(sibling, Peer.answer(other, {192, 0, 2, 2}), fin: true)
        Quicx.wait_closed(conn)
      end)

    tasks =
      for _ <- 1..2, do: Task.async(fn -> Doqx.resolve(client, "example.test", :a) end)

    # Which query opens the first stream is not fixed.
    assert_receive {ref, {:error, %Error{kind: :unsupported, reason: :invalid_rdata}}}, 1_000
    Process.demonitor(ref, [:flush])
    send(peer_pid(), :answer_sibling)
    [sibling] = Enum.reject(tasks, &(&1.ref == ref))
    assert {:ok, %{answers: [%{data: {192, 0, 2, 2}}]}} = Task.await(sibling)
    assert :ok = Doqx.close(client)
  end

  test "T06 capacity is refused before opening another stream", ctx do
    test = self()

    client =
      connect(
        ctx,
        fn conn ->
          {:ok, stream} = Quicx.accept_stream(conn)
          {query, _} = Peer.read!(stream)
          send(test, :occupied)
          receive do: (:release -> :ok)
          :ok = Quicx.send(stream, Peer.answer(query, {192, 0, 2, 1}), fin: true)
          {:ok, next} = Quicx.accept_stream(conn)
          {query, _} = Peer.read!(next)
          if next.id != 4, do: raise("unexpected stream ID")
          :ok = Quicx.send(next, Peer.answer(query, {192, 0, 2, 2}), fin: true)
          Quicx.wait_closed(conn)
        end,
        max_in_flight: 1
      )

    active = Task.async(fn -> Doqx.resolve(client, "first.test", :a) end)
    assert_receive :occupied, 1_000
    assert {:error, %Error{kind: :overloaded}} = Doqx.resolve(client, "second.test", :a)
    send(peer_pid(), :release)
    assert {:ok, _} = Task.await(active)

    assert {:ok, %Message{answers: [%{data: {192, 0, 2, 2}}]}} =
             Doqx.resolve(client, "third.test", :a)

    assert :ok = Doqx.close(client)
  end

  for fault <- [:nonzero_id, :empty_stream, :early_fin, :missing_fin, :keepalive, :mismatch] do
    @tag fault: fault
    test "T05 client closes on #{fault}", %{fault: fault} = ctx do
      test = self()

      client =
        connect(
          ctx,
          fn conn ->
            {:ok, stream} = Quicx.accept_stream(conn)
            {query, _} = Peer.read!(stream)
            :ok = invalid_response(stream, query, fault)
            send(test, {:closed, Quicx.wait_closed(conn, 2_000)})
            # Keep the send half alive until the peer closes the connection.
            _ = Quicx.finish(stream)
          end,
          fin_grace: 100
        )

      assert {:error, %Error{kind: :protocol, code: 2}} = Doqx.resolve(client, "example.test", :a)
      assert_receive {:closed, {:ok, {:peer_closed, 2, ""}}}, 1_000
    end
  end

  test "T05 client closes on STOP during a partially accepted query write", ctx do
    test = self()

    client =
      connect(
        ctx,
        fn conn ->
          {:ok, stream} = Quicx.accept_stream(conn)
          {:ok, <<size::16, id::16, _::binary>>} = Quicx.recv(stream, 32, 1_000)
          send(test, {:prefix, stream.id, size, id})
          :ok = Quicx.stop_sending(stream, 3)
          send(test, {:closed, Quicx.wait_closed(conn, 2_000)})
          _ = Quicx.close(stream)
        end,
        [],
        stream_window: 1024
      )

    assert {:error, %Error{kind: :protocol, stage: :write, reason: :peer_stop_sending}} =
             Doqx.query(client, big_query())

    assert_receive {:prefix, 0, size, 0}
    assert size > 1_024
    assert_receive {:closed, {:ok, {:peer_closed, 2, ""}}}, 1_000
  end

  test "T05 client closes on STOP after the query was fully delivered", ctx do
    test = self()

    client =
      connect(ctx, fn conn ->
        {:ok, stream} = Quicx.accept_stream(conn)
        # Leave the query unread so that Quicx still sends STOP_SENDING, and give
        # the client time to see that it was delivered.
        Process.sleep(100)
        :ok = Quicx.stop_sending(stream, 3)
        send(test, {:closed, Quicx.wait_closed(conn, 2_000)})
        _ = Quicx.close(stream)
      end)

    assert {:error, %Error{kind: :protocol, reason: :peer_stop_sending, code: 2}} =
             Doqx.resolve(client, "late.test", :a, timeout: 1_000)

    assert_receive {:closed, {:ok, {:peer_closed, 2, ""}}}, 1_000
  end

  test "T05 STOP after a completed response leaves the connection reusable", ctx do
    test = self()

    client =
      connect(ctx, fn conn ->
        {:ok, stream} = Quicx.accept_stream(conn)
        {:ok, <<size::16>>} = Quicx.recv(stream, 2)
        {:ok, bytes} = Quicx.recv(stream, size)
        {:ok, query} = Doqx.DNS.Codec.decode(bytes)
        :ok = Quicx.send(stream, Peer.answer(query, {192, 0, 2, 1}), fin: true)
        receive do: (:stop -> :ok)
        send(test, {:stop_result, Quicx.stop_sending(stream, 3)})
        {:ok, next} = Quicx.accept_stream(conn)
        {query, _} = Peer.read!(next)
        :ok = Quicx.send(next, Peer.answer(query, {192, 0, 2, 2}), fin: true)
        Quicx.wait_closed(conn)
      end)

    assert {:ok, _} = Doqx.resolve(client, "first.test", :a)
    send(peer_pid(), :stop)
    assert_receive {:stop_result, :ok}, 1_000

    assert {:ok, %{answers: [%{data: {192, 0, 2, 2}}]}} = Doqx.resolve(client, "next.test", :a)
    assert :ok = Doqx.close(client)
  end

  test "T05 client grants no stream credit to the server", ctx do
    test = self()

    client =
      connect(ctx, fn conn ->
        opened = for type <- [:uni, :bidi], do: Quicx.open_stream(conn, type, 50)
        send(test, {:opened, opened})
        Quicx.wait_closed(conn)
      end)

    assert_receive {:opened, [{:error, :timeout}, {:error, :timeout}]}, 1_000
    assert :ok = Doqx.close(client)
  end

  test "T03 a stalled partial write times out without replaying and resets the send half", ctx do
    test = self()

    client =
      connect(
        ctx,
        fn conn ->
          {:ok, stream} = Quicx.accept_stream(conn)
          {:ok, <<size::16, id::16>>} = Quicx.recv(stream, 4)
          send(test, {:prefix, size, id})
          receive do: (:drain -> :ok)
          send(test, {:abandoned, Quicx.wait_delivered(stream, 1_000), read_reset(stream, 0)})
          {:ok, next} = Quicx.accept_stream(conn)
          {query, _} = Peer.read!(next)
          send(test, {:reused, next.id})
          :ok = Quicx.send(next, Peer.answer(query, {192, 0, 2, 1}), fin: true)
          Quicx.wait_closed(conn)
        end,
        [],
        stream_window: 1024
      )

    assert {:error, %Error{kind: :timeout, stage: :write}} =
             Doqx.query(client, big_query(), timeout: 500)

    assert_receive {:prefix, size, 0}
    send(peer_pid(), :drain)
    assert_receive {:abandoned, {:error, {:stopped, 3}}, {{:error, {:reset, 3}}, accepted}}, 1_000
    assert accepted < size
    assert {:ok, _} = Doqx.resolve(client, "next.test", :a)
    assert_receive {:reused, 4}
    assert :ok = Doqx.close(client)
  end

  test "T03/T06 opening without peer credit is bounded", ctx do
    test = self()

    client =
      connect(
        ctx,
        fn conn ->
          send(test, :connected)
          send(test, {:closed, Quicx.wait_closed(conn)})
        end,
        [],
        max_streams: 0
      )

    assert_receive :connected, 1_000

    assert {:error, %Error{kind: :invalid_query, stage: :encode}} =
             Doqx.query(client, %{big_query() | id: 1})

    assert {:error, %Error{kind: :timeout, stage: :open}} =
             Doqx.resolve(client, "stall.test", :a, timeout: 100)

    assert :ok = Doqx.close(client)
    assert_receive {:closed, {:ok, {:peer_closed, 0, ""}}}, 1_000
  end

  test "T04 idle timeout closes an unused client", ctx do
    test = self()

    client =
      connect(
        ctx,
        fn conn ->
          send(test, {:closed, Quicx.wait_closed(conn)})
        end,
        idle_timeout: 100
      )

    monitor = Process.monitor(client)
    assert_receive {:DOWN, ^monitor, :process, ^client, :normal}, 2_000
    assert_receive {:closed, {:ok, :timeout}}, 2_000
    assert {:error, %Error{kind: :closed}} = Doqx.resolve(client, "idle.test", :a)
  end

  test "T04 unexpected application codes are unspecified and peer details stay private", ctx do
    client =
      connect(ctx, fn conn ->
        {:ok, stream} = Quicx.accept_stream(conn)
        Peer.read!(stream)
        :ok = Quicx.reset(stream, 99)
        {:ok, next} = Quicx.accept_stream(conn)
        Peer.read!(next)
        Quicx.close(conn, 99, "arbitrary peer detail")
        # Dropping an unfinished stream could reset it before the connection closes.
        _ = Quicx.close(next)
      end)

    assert {:error, %Error{kind: :transport, reason: :peer_reset, code: 5}} =
             Doqx.resolve(client, "reset.test", :a)

    assert {:error, %Error{kind: :closed, reason: :peer_closed, code: 5} = error} =
             Doqx.resolve(client, "closed.test", :a)

    refute Exception.message(error) =~ "arbitrary peer detail"
  end

  test "T07 administrative close drains the caller mailbox and rejects new work", ctx do
    test = self()

    client =
      connect(ctx, fn conn ->
        {:ok, stream} = Quicx.accept_stream(conn)
        Peer.read!(stream)
        send(test, :waiting)
        send(test, {:closed, Quicx.wait_closed(conn)})
        _ = Quicx.close(stream)
      end)

    sampling_caller =
      Task.async(fn ->
        result = Doqx.resolve(client, "pending.test", :a)
        {result, Process.info(self(), :messages)}
      end)

    assert_receive :waiting, 1_000
    assert :ok = Doqx.close(client)
    assert {{:error, %Error{kind: :closed}}, {:messages, []}} = Task.await(sampling_caller)
    assert_receive {:closed, {:ok, {:peer_closed, 0, ""}}}, 1_000
    assert {:error, %Error{kind: :closed}} = Doqx.resolve(client, "after.test", :a)
  end

  defp read_reset(stream, bytes) do
    case Quicx.recv(stream, 0, 1_000) do
      {:ok, data} -> read_reset(stream, bytes + byte_size(data))
      terminal -> {terminal, bytes}
    end
  end

  defp big_query do
    %Message{
      questions: [%Doqx.Question{name: "large.test", type: :a}],
      edns: %{Doqx.DNS.Padding.edns() | options: [{65000, :binary.copy(<<0>>, 20_000)}]}
    }
  end

  defp invalid_response(stream, query, :nonzero_id),
    do: Quicx.send(stream, Peer.frame(%{Message.reply(query) | id: 2}), fin: true)

  defp invalid_response(stream, _, :empty_stream), do: Quicx.finish(stream)
  defp invalid_response(stream, _, :early_fin), do: Quicx.send(stream, <<0, 30, 0>>, fin: true)

  defp invalid_response(stream, query, :missing_fin),
    do: Quicx.send(stream, Peer.frame(Message.reply(query)))

  defp invalid_response(stream, query, :keepalive),
    do: Quicx.send(stream, Peer.keepalive_frame(Message.reply(query)), fin: true)

  defp invalid_response(stream, query, :mismatch) do
    [question] = query.questions
    response = Message.reply(%{query | questions: [%{question | name: "unrelated.test."}]})
    Quicx.send(stream, Peer.frame(response), fin: true)
  end

  defp connect(ctx, fun, options \\ [], transport \\ []) do
    test = self()

    listener =
      start_supervised!(
        Peer.child(
          ctx,
          fn conn ->
            send(test, {:peer, self()})
            fun.(conn)
          end,
          transport
        )
      )

    {:ok, {_, port}} = Quicx.Listener.sockname(listener)
    opts = [port: port, bootstrap_ip: {127, 0, 0, 1}, ca_file: ctx.ca] ++ options
    assert {:ok, client} = Doqx.connect("localhost", opts)
    client
  end

  defp peer_pid do
    assert_receive {:peer, peer}, 1_000
    peer
  end
end
