defmodule Doqx.SupervisedClientTest do
  use ExUnit.Case, async: true

  alias Doqx.{Error, Message}
  alias Doqx.TestPeer, as: Peer

  defmodule Handler do
    @behaviour Doqx.Handler

    @impl true
    def handle_query(query, %{peer: peer}, test) do
      send(test, {:query_from, peer})
      {:ok, Message.reply(query)}
    end
  end

  setup_all do
    Doqx.TestCertificates.create()
  end

  test "T04 reconnects on the next query after an idle timeout", ctx do
    {_, port} = listener(ctx)
    client = client(ctx, port, idle_timeout: 500)
    assert {:ok, _} = Doqx.resolve(client, "one.test", :a)
    wait_disconnected(client)
    assert {:ok, _} = Doqx.resolve(client, "two.test", :a)
    assert_receive {:query_from, first}
    assert_receive {:query_from, second}
    assert first != second
  end

  test "T04 concurrent callers share one reconnection", ctx do
    {_, port} = listener(ctx)
    client = client(ctx, port, idle_timeout: 500)
    wait_disconnected(client)

    results =
      1..16
      |> Task.async_stream(fn _ -> Doqx.resolve(client, "shared.test", :a) end,
        max_concurrency: 16
      )
      |> Enum.to_list()

    assert Enum.all?(results, &match?({:ok, {:ok, _}}, &1))

    peers =
      for _ <- 1..16 do
        assert_receive {:query_from, peer}
        peer
      end

    assert [_] = Enum.uniq(peers)
  end

  test "T04 recovers once a restarted server is reachable", ctx do
    {id, port} = listener(ctx)
    client = client(ctx, port)
    assert {:ok, _} = Doqx.resolve(client, "up.test", :a)
    :ok = stop_supervised(id)
    wait_disconnected(client)
    socket = occupy(port)

    assert {:error, %Error{kind: :timeout}} = Doqx.resolve(client, "down.test", :a, timeout: 200)
    :gen_udp.close(socket)
    listener(ctx, port: port)
    assert {:ok, _} = Doqx.resolve(client, "up.test", :a)
  end

  test "T04 a failed reconnection reports its cause and is retried", ctx do
    {id, port} = listener(ctx)
    client = client(ctx, port)
    :ok = stop_supervised(id)
    wait_disconnected(client)
    :gen_udp.close(occupy(port))
    expired = %{ctx | cert: Path.join(ctx.dir, "expired.pem")}
    {id, _} = listener(expired, port: port)

    assert {:error, %Error{kind: :tls, stage: :connect}} = Doqx.resolve(client, "bad.test", :a)
    assert Process.alive?(client)
    :ok = stop_supervised(id)
    :gen_udp.close(occupy(port))
    listener(ctx, port: port)
    assert {:ok, _} = Doqx.resolve(client, "good.test", :a)
  end

  test "T06 callers waiting for a reconnection are bounded and released on close", ctx do
    {id, port} = listener(ctx)
    client = client(ctx, port, max_in_flight: 1)
    :ok = stop_supervised(id)
    wait_disconnected(client)
    occupy(port)

    waiting = Task.async(fn -> Doqx.resolve(client, "waiting.test", :a) end)
    wait_until(fn -> match?(%{waiting: [_]}, :sys.get_state(client)) end)

    assert {:error, %Error{kind: :overloaded}} = Doqx.resolve(client, "full.test", :a)
    assert :ok = Doqx.close(client)
    assert {:error, %Error{kind: :closed}} = Task.await(waiting)
  end

  test "T06 a caller that exits while waiting for a reconnection frees its place", ctx do
    {id, port} = listener(ctx)
    client = client(ctx, port, max_in_flight: 1)
    :ok = stop_supervised(id)
    wait_disconnected(client)
    occupy(port)

    cancelled = Task.async(fn -> Doqx.resolve(client, "cancelled.test", :a, timeout: 60_000) end)
    wait_until(fn -> match?(%{waiting: [_]}, :sys.get_state(client)) end)
    Task.shutdown(cancelled, :brutal_kill)

    # Queued until its own deadline, not turned away.
    assert {:error, %Error{kind: :timeout}} = Doqx.resolve(client, "next.test", :a, timeout: 200)
  end

  test "T05 a protocol violation releases every query worker and allows a reconnection", ctx do
    test = self()

    peer =
      start_supervised!(
        Peer.child(ctx, fn conn ->
          {:ok, first} = Quicx.accept_stream(conn)
          {query, _} = Peer.read!(first)

          if hd(query.questions).name == "violate.test." do
            {:ok, second} = Quicx.accept_stream(conn)
            Peer.read!(second)
            send(test, {:both_pending, self()})
            receive do: (:violate -> :ok)
            :ok = Quicx.send(first, Peer.frame(%{Message.reply(query) | id: 1}), fin: true)
            send(test, {:closed, Quicx.wait_closed(conn, 2_000)})
            _ = Quicx.close(second)
          else
            :ok = Quicx.send(first, Peer.answer(query, {192, 0, 2, 1}), fin: true)
            Quicx.wait_closed(conn)
          end
        end)
      )

    {:ok, {_, port}} = Quicx.Listener.sockname(peer)
    client = client(ctx, port)
    tasks = for _ <- 1..2, do: Task.async(fn -> Doqx.resolve(client, "violate.test", :a) end)
    assert_receive {:both_pending, peer}, 1_000
    workers = for {_, %{worker: worker}} <- :sys.get_state(client).pending, do: worker
    monitors = Enum.map(workers, &Process.monitor/1)
    send(peer, :violate)

    assert [{:error, %Error{kind: :protocol}}, {:error, %Error{kind: :protocol}}] =
             Task.await_many(tasks)

    assert_receive {:closed, {:ok, {:peer_closed, 2, ""}}}, 1_000
    assert [_, _] = monitors
    for monitor <- monitors, do: assert_receive({:DOWN, ^monitor, :process, _, _}, 1_000)
    assert {:ok, %{answers: [_]}} = Doqx.resolve(client, "next.test", :a)
  end

  test "T07 an administrative close is final", ctx do
    {_, port} = listener(ctx)
    client = client(ctx, port)
    monitor = Process.monitor(client)
    assert :ok = Doqx.close(client)
    assert_receive {:DOWN, ^monitor, :process, ^client, :normal}
    assert {:error, %Error{kind: :closed}} = Doqx.resolve(client, "closed.test", :a)
  end

  test "T04 keep-alives hold an idle connection open", ctx do
    {_, port} = listener(ctx)
    client = client(ctx, port, idle_timeout: 1_000, keep_alive_interval: 100)
    assert {:ok, _} = Doqx.resolve(client, "one.test", :a)
    Process.sleep(2_000)
    assert {:ok, _} = Doqx.resolve(client, "two.test", :a)
    assert_receive {:query_from, peer}
    assert_receive {:query_from, ^peer}

    for invalid <- [0, 99, :infinity, 300_001] do
      assert {:error, %Error{kind: :invalid_options}} =
               Doqx.connect("localhost", keep_alive_interval: invalid)
    end
  end

  defp listener(ctx, extra \\ []) do
    id = make_ref()

    opts =
      [port: 0, certfile: ctx.cert, keyfile: ctx.key, handler: {Handler, self()}]
      |> Keyword.merge(extra)

    pid = start_supervised!(Supervisor.child_spec({Doqx.Listener, opts}, id: id))
    assert {:ok, {_, port}} = Doqx.Listener.sockname(pid)
    {id, port}
  end

  defp client(ctx, port, extra \\ []) do
    opts = [host: "localhost", bootstrap_ip: {127, 0, 0, 1}, port: port, ca_file: ctx.ca]
    start_supervised!({Doqx.Client, opts ++ extra})
  end

  # Holds the port of a stopped listener without answering, once it is free.
  defp occupy(port, attempts \\ 500) do
    case :gen_udp.open(port, ip: {127, 0, 0, 1}, active: false) do
      {:ok, socket} ->
        socket

      {:error, :eaddrinuse} when attempts > 0 ->
        Process.sleep(10)
        occupy(port, attempts - 1)
    end
  end

  defp wait_disconnected(client),
    do: wait_until(fn -> match?(%{conn: nil}, :sys.get_state(client)) end)

  defp wait_until(fun, attempts \\ 300) do
    cond do
      fun.() ->
        :ok

      attempts == 0 ->
        flunk("condition not met")

      true ->
        Process.sleep(10)
        wait_until(fun, attempts - 1)
    end
  end
end
