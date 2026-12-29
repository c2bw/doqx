defmodule Doqx.ListenerTest do
  use ExUnit.Case, async: true
  import ExUnit.CaptureLog
  @moduletag :capture_log
  alias Doqx.{Error, Message, Record, Wire}
  alias Doqx.DNS.{Codec, Padding}
  alias Doqx.TestPeer, as: Peer

  defmodule Handler do
    @behaviour Doqx.Handler
    def handle_query(query, %{request_ref: ref, deadline: deadline}, {test, policy}) do
      [question] = query.questions
      send(test, {:handler, question.name, self(), ref, deadline})

      case policy do
        :barrier ->
          receive do: (:respond -> answer(query))

        :failures ->
          case question.name do
            "crash.test." -> raise "private callback failure"
            "kill.test." -> Process.exit(self(), :kill)
            "block.test." -> receive do: (:never -> answer(query))
            "invalid.test." -> :bad_return
            "mismatch.test." -> {:ok, Message.reply(%{query | questions: []})}
            "refuse.test." -> {:error, :refused}
            _ -> answer(query)
          end
      end
    end

    defp answer(query) do
      [question] = query.questions
      record = %Record{name: question.name, type: :a, data: {192, 0, 2, 1}}
      {:ok, Message.reply(query, aa: true, answers: [record])}
    end
  end

  setup_all do
    Doqx.TestCertificates.create()
  end

  test "T02 full vertical slice with barrier-ordered response completion", ctx do
    {_, port} = listener(ctx, :barrier)
    client = connect(ctx, port)

    single = Task.async(fn -> Doqx.resolve(client, "example.test", :a) end)
    one = handler("example.test.")
    send(one, :respond)
    assert {:ok, %{answers: [%{data: {192, 0, 2, 1}}]}} = Task.await(single)

    first = Task.async(fn -> Doqx.resolve(client, "first.test", :a) end)
    first_handler = handler("first.test.")
    second = Task.async(fn -> Doqx.resolve(client, "second.test", :a) end)
    second_handler = handler("second.test.")
    send(second_handler, :respond)
    assert {:ok, %{answers: [%{name: "second.test."}]}} = Task.await(second)
    refute Task.yield(first, 0)
    send(first_handler, :respond)
    assert {:ok, %{answers: [%{name: "first.test."}]}} = Task.await(first)
    assert :ok = Doqx.close(client)
  end

  test "T03 receives client STOP while handler is running and cancels work", ctx do
    {_, port} = listener(ctx, :barrier)
    client = connect(ctx, port)
    owner = spawn(fn -> Doqx.resolve(client, "cancel.test", :a) end)
    running = handler("cancel.test.")
    monitor = Process.monitor(running)
    Process.exit(owner, :kill)
    assert_receive {:DOWN, ^monitor, :process, ^running, :killed}, 1_000

    next = Task.async(fn -> Doqx.resolve(client, "next.test", :a) end)
    send(handler("next.test."), :respond)
    assert {:ok, _} = Task.await(next)
  end

  test "T04 exceptions, exits, invalid output and handler timeout yield SERVFAIL", ctx do
    {_, port} = listener(ctx, :failures, handler_timeout: 150)
    client = connect(ctx, port)

    for name <- ~w(crash.test kill.test invalid.test mismatch.test block.test) do
      assert {:ok, %{rcode: :servfail, answers: []}} = Doqx.resolve(client, name, :a)
    end

    assert {:ok, %{rcode: :refused}} = Doqx.resolve(client, "refuse.test", :a)
    assert {:ok, %{rcode: :noerror}} = Doqx.resolve(client, "sibling.test", :a)
  end

  test "T04 handler failures are logged without their details", ctx do
    {_, port} = listener(ctx, :failures)
    client = connect(ctx, port)

    log =
      capture_log(fn ->
        for name <- ~w(crash.test kill.test invalid.test),
            do: assert({:ok, %{rcode: :servfail}} = Doqx.resolve(client, name, :a))
      end)

    assert log =~ "Doqx.ListenerTest.Handler raised RuntimeError"
    assert log =~ "test/integration/listener_test.exs:"
    assert log =~ "Doqx.ListenerTest.Handler was killed"
    assert log =~ "Doqx.ListenerTest.Handler returned an invalid value"
    refute log =~ "private callback failure"
    refute log =~ "crash.test"
    refute log =~ "bad_return"
  end

  test "T01 reloading certificates affects new connections only", ctx do
    renewed = Doqx.TestCertificates.create()
    certfile = Path.join(renewed.dir, "live.pem")
    keyfile = Path.join(renewed.dir, "live-key.pem")
    File.cp!(ctx.cert, certfile)
    File.cp!(ctx.key, keyfile)
    {listener, port} = listener(ctx, :failures, certfile: certfile, keyfile: keyfile)
    existing = connect(ctx, port)

    # A half-finished renewal is refused and the old certificate stays in use.
    File.cp!(renewed.cert, certfile)

    assert {:error, %Error{kind: :tls, stage: :reload, reason: :key_mismatch}} =
             Doqx.Listener.reload_certs(listener)

    assert {:ok, _} = Doqx.resolve(connect(ctx, port), "old.test", :a)

    File.cp!(renewed.key, keyfile)
    assert :ok = Doqx.Listener.reload_certs(listener)
    assert {:ok, _} = Doqx.resolve(connect(renewed, port), "new.test", :a)
    assert {:ok, _} = Doqx.resolve(existing, "existing.test", :a)

    assert {:error, %Error{kind: :tls}} =
             Doqx.connect("localhost",
               bootstrap_ip: {127, 0, 0, 1},
               port: port,
               ca_file: ctx.ca
             )

    :ok = GenServer.stop(listener)
    assert {:error, %Error{kind: :closed}} = Doqx.Listener.reload_certs(listener)
  end

  test "T08 stats count handshakes and open connections", ctx do
    {listener, port} = listener(ctx, :failures)

    assert {:ok, %{completed: 0, failed: 0, connections: 0}} = Doqx.Listener.stats(listener)
    client = connect(ctx, port)
    assert {:ok, _} = Doqx.resolve(client, "example.test", :a)

    # This client does not trust the certificate.
    assert {:error, %Error{kind: :tls}} =
             Doqx.connect("localhost", bootstrap_ip: {127, 0, 0, 1}, port: port)

    stats = wait_for_stats(listener, &(&1.failed == 1))
    assert %{completed: 1, timed_out: 0, refused: 0, retried: 0, connections: 1} = stats
    assert is_integer(stats.pending)

    assert :ok = Doqx.close(client)
    wait_for_stats(listener, &(&1.connections == 0))

    :ok = GenServer.stop(listener)
    assert {:error, %Error{kind: :closed, stage: :stats}} = Doqx.Listener.stats(listener)
  end

  test "T07 unexpected messages leave the listener running", ctx do
    {listener, port} = listener(ctx, :failures)
    client = connect(ctx, port)
    %{admission: admission} = :sys.get_state(listener)

    for pid <- [listener, admission] do
      send(pid, :unexpected)
      send(pid, {:EXIT, self(), :unexpected})
      assert _ = :sys.get_state(pid)
    end

    assert {:ok, %{answers: [_]}} = Doqx.resolve(client, "example.test", :a)
  end

  test "T04 reset before FIN terminates only the affected stream without dispatch", ctx do
    {_, port} = listener(ctx, :failures)
    conn = raw(ctx, port)
    assert {:ok, stream} = Quicx.open_stream(conn, :bidi)
    assert :ok = Quicx.send(stream, Peer.frame(query()))
    assert :ok = Quicx.wait_delivered(stream, 10) |> reset_wait()
    assert :ok = Quicx.reset(stream, 3)
    assert {:error, {:reset, 0}} = Quicx.recv(stream, 0, 1_000)
    refute_received {:handler, _, _, _, _}

    assert {:ok, next} = Quicx.open_stream(conn, :bidi)
    assert :ok = Quicx.send(next, Peer.frame(query()), fin: true)
    assert {%Message{rcode: :noerror}, _} = Peer.read!(next)
    _ = handler("example.test.")
  end

  test "D03 negotiates OPT, pads EDNS peers, and leaves EDNS-free responses valid", ctx do
    {_, port} = listener(ctx, :failures)
    conn = raw(ctx, port)

    for query <- [
          query(),
          %{query() | edns: Padding.edns()},
          %{query() | edns: %{Padding.edns() | version: 1}}
        ] do
      assert {:ok, stream} = Quicx.open_stream(conn, :bidi)
      assert :ok = Quicx.send(stream, Peer.frame(query), fin: true)
      assert {response, bytes} = Peer.read!(stream)

      case query.edns do
        nil -> assert response.edns == nil and response.rcode == :noerror
        %{version: 0} -> assert response.edns.version == 0 and byte_size(bytes) == 468
        %{version: 1} -> assert response.rcode == :badvers and byte_size(bytes) == 468
      end
    end
  end

  test "D04 refuses transfers, returns NOTIMP for UPDATE and FORMERR for bad question count",
       ctx do
    {_, port} = listener(ctx, :failures)
    conn = raw(ctx, port)
    [q] = query().questions

    for {request, rcode} <- [
          {%{query() | questions: [%{q | type: :axfr}]}, :refused},
          {%{query() | opcode: 5}, :notimp},
          {%{query() | questions: []}, :formerr}
        ] do
      assert {:ok, stream} = Quicx.open_stream(conn, :bidi)
      assert :ok = Quicx.send(stream, Peer.frame(request), fin: true)
      assert {%Message{rcode: ^rcode}, _} = Peer.read!(stream)
    end

    refute_received {:handler, _, _, _, _}
  end

  for fault <- [
        :nonzero_id,
        :empty_stream,
        :early_fin,
        :duplicate,
        :keepalive,
        :missing_fin
      ] do
    @tag fault: fault
    test "T05 listener closes on #{fault}", %{fault: fault} = ctx do
      {_, port} = listener(ctx, :failures, fin_grace: 100)
      conn = raw(ctx, port)
      assert {:ok, stream} = Quicx.open_stream(conn, :bidi)
      provoke(stream, fault)
      assert {:ok, {:peer_closed, 2, ""}} = Quicx.wait_closed(conn, 1_000)
      assert {:error, _} = Quicx.send(stream, "already closed")
      refute_received {:handler, _, _, _, _}
    end
  end

  test "T05 listener grants no unidirectional credit and keeps serving queries", ctx do
    {_, port} = listener(ctx, :failures, max_in_flight: 1)
    conn = raw(ctx, port)
    assert {:error, :timeout} = Quicx.open_stream(conn, :uni, 100)

    assert {:ok, stream} = Quicx.open_stream(conn, :bidi)
    assert {:error, :timeout} = Quicx.open_stream(conn, :bidi, 50)
    assert :ok = Quicx.send(stream, Peer.frame(query()), fin: true)
    assert {%Message{rcode: :noerror}, _} = Peer.read!(stream)
  end

  test "T06 global saturation refuses the other connection and recovers after cancellation",
       ctx do
    {_, port} = listener(ctx, :barrier, max_global: 1)
    first_client = connect(ctx, port)
    first = Task.async(fn -> Doqx.resolve(first_client, "first.test", :a) end)
    blocked = handler("first.test.")
    second_client = connect(ctx, port)
    assert {:error, %Error{code: 4}} = Doqx.resolve(second_client, "second.test", :a)
    send(blocked, :respond)
    assert {:ok, _} = Task.await(first)
    assert :ok = Doqx.close(first_client)

    third_client = connect(ctx, port)
    third = Task.async(fn -> Doqx.resolve(third_client, "third.test", :a) end)
    send(handler("third.test."), :respond)
    assert {:ok, _} = Task.await(third)
  end

  test "T06 stalled prefix is bounded and closes with the local read policy", ctx do
    {_, port} = listener(ctx, :failures, read_timeout: 100)
    conn = raw(ctx, port)
    assert {:ok, stream} = Quicx.open_stream(conn, :bidi)
    assert :ok = Quicx.send(stream, <<0>>)
    assert {:ok, {:peer_closed, 0, ""}} = Quicx.wait_closed(conn, 1_000)
    assert {:error, _} = Quicx.send(stream, "already closed")
    refute_received {:handler, _, _, _, _}
  end

  test "T07 listener drains an admitted handler and closes with code zero", ctx do
    {listener, port} = listener(ctx, :barrier)
    client = connect(ctx, port)
    query = Task.async(fn -> Doqx.resolve(client, "drain.test", :a) end)
    active = handler("drain.test.")
    stop = Task.async(fn -> GenServer.stop(listener, :shutdown, 7_000) end)
    send(active, :respond)
    assert {:ok, %{answers: [_]}} = Task.await(query)
    assert :ok = Task.await(stop)
    assert :ok = rebind(port, System.monotonic_time(:millisecond) + 5_000)
  end

  test "T07 bounded listener shutdown terminates a blocked handler", ctx do
    {listener, port} = listener(ctx, :barrier, drain_timeout: 100)
    client = connect(ctx, port)
    query = Task.async(fn -> Doqx.resolve(client, "blocked.test", :a) end)
    active = handler("blocked.test.")
    ref = Process.monitor(active)
    assert :ok = GenServer.stop(listener, :shutdown, 7_000)
    assert {:error, %Error{kind: :closed}} = Task.await(query)
    assert_receive {:DOWN, ^ref, :process, ^active, _}, 1_000
  end

  test "T06 failed transfer closes the affected connection and releases admission", ctx do
    {listener, port} = listener(ctx, :failures, max_global: 1)
    conn = raw(ctx, port)

    blocked_handoff(listener, conn, fn _owner, worker ->
      ref = Process.monitor(worker)
      Process.exit(worker, :kill)
      assert_receive {:DOWN, ^ref, :process, ^worker, :killed}, 1_000
    end)

    assert {:ok, {:peer_closed, 1, ""}} = Quicx.wait_closed(conn, 1_000)
    assert_admission_empty(listener)
    other = connect(ctx, port)
    assert {:ok, %{answers: [_]}} = Doqx.resolve(other, "example.test", :a)
  end

  test "T07 owner death during a blocked handoff releases global admission", ctx do
    {listener, port} = listener(ctx, :failures, max_global: 1)
    conn = raw(ctx, port)

    blocked_handoff(listener, conn, fn owner, worker ->
      ref = Process.monitor(worker)
      Process.exit(owner, :kill)
      assert_receive {:DOWN, ^ref, :process, ^worker, _}, 1_000
      assert {:ok, {:peer_closed, 1, _}} = Quicx.wait_closed(conn, 1_000)
    end)

    assert_admission_empty(listener)
    other = connect(ctx, port)
    assert {:ok, %{answers: [_]}} = Doqx.resolve(other, "example.test", :a)
  end

  test "D04 recoverable wire syntax returns FORMERR; signed wire input is abandoned", ctx do
    {_, port} = listener(ctx, :failures)
    conn = raw(ctx, port)
    [q] = query().questions

    assert {:ok, stream} = Quicx.open_stream(conn, :bidi)
    assert :ok = Quicx.send(stream, Peer.frame(%{query() | questions: [q, q]}), fin: true)
    assert {%Message{rcode: :formerr, questions: []}, _} = Peer.read!(stream)

    {:ok, <<head::binary-size(10), 0::16, question::binary>>} = Codec.encode(query())
    invalid_a = <<0, 1::16, 1::16, 0::32, 1::16, 42>>
    signed = <<0, 250::16, 255::16, 0::32, 0::16>>

    assert {:ok, bad} = Quicx.open_stream(conn, :bidi)
    assert {:ok, frame} = Wire.encode(head <> <<1::16>> <> question <> invalid_a)
    assert :ok = Quicx.send(bad, frame, fin: true)
    assert {%Message{rcode: :formerr, questions: []}, _} = Peer.read!(bad)

    assert {:ok, signed_stream} = Quicx.open_stream(conn, :bidi)
    assert {:ok, frame} = Wire.encode(head <> <<2::16>> <> question <> invalid_a <> signed)
    assert :ok = Quicx.send(signed_stream, frame, fin: true)
    assert {:error, {:reset, 1}} = Quicx.recv(signed_stream, 0, 1_000)
    refute_received {:handler, _, _, _, _}
  end

  defp rebind(port, deadline) do
    case :gen_udp.open(port, ip: {127, 0, 0, 1}, active: false) do
      {:ok, socket} ->
        :gen_udp.close(socket)

      {:error, :eaddrinuse} ->
        assert System.monotonic_time(:millisecond) < deadline
        Process.sleep(10)
        rebind(port, deadline)
    end
  end

  defp blocked_handoff(listener, conn, action) do
    %{admission: admission, listener: quicx} = :sys.get_state(listener)
    %{supervisor: sup, acceptors: acceptors} = :sys.get_state(quicx)
    excluded = Map.values(acceptors)
    owner = wait_for_owner(sup, excluded, System.monotonic_time(:millisecond) + 1_000)
    assert 1 = :erlang.trace(owner, true, [:send])
    :ok = :sys.suspend(admission)

    try do
      assert {:ok, stream} = Quicx.open_stream(conn, :bidi)
      assert :ok = Quicx.send(stream, Peer.frame(query()), fin: true)

      assert_receive {:trace, ^owner, :send, {:"$gen_call", _, {:claim, worker}}, ^admission},
                     1_000

      action.(owner, worker)
    after
      if Process.alive?(owner), do: :erlang.trace(owner, false, [:send])
      :ok = :sys.resume(admission)
    end
  end

  defp assert_admission_empty(listener) do
    %{admission: admission} = :sys.get_state(listener)
    wait_for_admission(admission, System.monotonic_time(:millisecond) + 1_000)
  end

  defp wait_for_owner(sup, excluded, deadline) do
    case Task.Supervisor.children(sup) -- excluded do
      [pid] ->
        pid

      [] ->
        assert System.monotonic_time(:millisecond) < deadline
        Process.sleep(1)
        wait_for_owner(sup, excluded, deadline)
    end
  end

  defp wait_for_admission(admission, deadline) do
    {_, active} = :sys.get_state(admission)

    unless MapSet.size(active) == 0 do
      assert System.monotonic_time(:millisecond) < deadline
      Process.sleep(1)
      wait_for_admission(admission, deadline)
    end
  end

  defp wait_for_stats(listener, fun, deadline \\ System.monotonic_time(:millisecond) + 2_000) do
    assert {:ok, stats} = Doqx.Listener.stats(listener)

    if fun.(stats) do
      stats
    else
      assert System.monotonic_time(:millisecond) < deadline, inspect(stats)
      Process.sleep(5)
      wait_for_stats(listener, fun, deadline)
    end
  end

  defp reset_wait({:error, :timeout}), do: :ok

  defp provoke(stream, :nonzero_id),
    do: Quicx.send(stream, Peer.frame(%{query() | id: 1}), fin: true)

  defp provoke(stream, :empty_stream), do: Quicx.finish(stream)
  defp provoke(stream, :early_fin), do: Quicx.send(stream, <<0, 29, 0>>, fin: true)

  defp provoke(stream, :duplicate),
    do: Quicx.send(stream, [Peer.frame(query()), Peer.frame(query())], fin: true)

  defp provoke(stream, :missing_fin), do: Quicx.send(stream, Peer.frame(query()))

  defp provoke(stream, :keepalive) do
    {:ok, <<head::binary-size(10), 0::16, question::binary>>} = Codec.encode(query())

    {:ok, frame} =
      Wire.encode(
        head <> <<1::16>> <> question <> <<0, 41::16, 1232::16, 0::32, 4::16, 11::16, 0::16>>
      )

    Quicx.send(stream, frame, fin: true)
  end

  defp query do
    %Message{rd: true, questions: [%Doqx.Question{name: "example.test.", type: :a}]}
  end

  defp handler(name) do
    assert_receive {:handler, ^name, pid, ref, deadline}, 1_000
    assert is_reference(ref)
    assert is_integer(deadline)
    pid
  end

  defp listener(ctx, policy, extra \\ []) do
    opts = [port: 0, certfile: ctx.cert, keyfile: ctx.key, handler: {Handler, {self(), policy}}]
    id = make_ref()

    listener =
      start_supervised!(
        Supervisor.child_spec({Doqx.Listener, Keyword.merge(opts, extra)},
          id: id,
          restart: :temporary
        )
      )

    assert {:ok, {{127, 0, 0, 1}, port}} = Doqx.Listener.sockname(listener)
    {listener, port}
  end

  defp connect(ctx, port) do
    assert {:ok, client} =
             Doqx.connect("localhost", bootstrap_ip: {127, 0, 0, 1}, port: port, ca_file: ctx.ca)

    client
  end

  defp raw(ctx, port) do
    assert {:ok, conn} = Quicx.connect({127, 0, 0, 1}, port, alpn: ["doq"], cacertfile: ctx.ca)
    conn
  end
end
