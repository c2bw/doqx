defmodule Doqx.AcceptTest do
  use ExUnit.Case, async: true
  import ExUnit.CaptureLog
  @moduletag :capture_log

  alias Doqx.{Error, Message, Question}
  alias Doqx.TestPeer, as: Peer

  @local {127, 0, 0, 1}
  @other {127, 0, 0, 2}

  defmodule Handler do
    @behaviour Doqx.Handler

    @impl true
    def handle_query(query, _context, test) do
      send(test, :handler)
      {:ok, Message.reply(query)}
    end
  end

  defmodule Acceptor do
    @behaviour Doqx.Acceptor

    @impl true
    def accept(peer, {test, fun}) do
      send(test, {:accept, peer, self()})
      fun.(peer)
    end
  end

  defmodule OnePerAddress do
    @behaviour Doqx.Acceptor

    @impl true
    def accept({ip, _port}, registry) do
      {:ok, _} = Registry.register(registry, ip, nil)
      if Registry.count_match(registry, ip, :_) <= 1, do: :ok, else: :reject
    end
  end

  setup_all do
    Doqx.TestCertificates.create()
  end

  test "T09 a rejected peer cannot run a query and its slot is free right away", ctx do
    {listener, port} = listener(ctx, allow([@local]), max_connections: 1, drain_timeout: 60_000)

    for _ <- 1..3 do
      conn = raw(ctx, port, @other)
      {:ok, {@other, source}} = Quicx.sockname(conn)
      assert_receive {:accept, {@other, ^source}, pid}, 1_000
      monitor = Process.monitor(pid)

      # Either step can already find the connection closed.
      with {:ok, stream} <- Quicx.open_stream(conn, :bidi),
           :ok <- Quicx.send(stream, Peer.frame(query()), fin: true),
           do: assert({:error, _} = Quicx.recv(stream, 0, 1_000))

      assert {:ok, {:peer_closed, 5, ""}} = Quicx.wait_closed(conn, 1_000)
      assert_receive {:DOWN, ^monitor, :process, ^pid, _}, 1_000
      assert {:ok, %{connections: 0}} = Doqx.Listener.stats(listener)
    end

    refute_received :handler
    client = connect(ctx, port)
    assert {:ok, %{rcode: :noerror}} = Doqx.resolve(client, "example.test", :a)
    assert_received :handler
  end

  test "T09 a rejected Doqx client gets a closed error", ctx do
    {_, port} = listener(ctx, allow([]))

    result =
      with {:ok, client} <- Doqx.connect("localhost", options(ctx, port)),
           do: Doqx.resolve(client, "example.test", :a)

    assert {:error, %Error{kind: :closed}} = result
    refute_received :handler
  end

  test "T09 rejected peers that keep reconnecting do not lock out an allowed client", ctx do
    {_, port} = listener(ctx, allow([@local]), max_connections: 2)

    # Each of them holds its connection for as long as the listener lets it.
    flood =
      for _ <- 1..4 do
        {:ok, endpoint} = Quicx.open_client(ip: @other)
        start_supervised!({Task, fn -> reconnect(ctx, endpoint, port) end}, id: make_ref())
      end

    for _ <- 1..30, do: assert_receive({:accept, {@other, _}, _}, 5_000)

    # Every attempt succeeds, not just some.
    for _ <- 1..40 do
      client = connect(ctx, port)
      assert {:ok, %{rcode: :noerror}} = Doqx.resolve(client, "example.test", :a)
      assert :ok = Doqx.close(client)
    end

    assert Enum.all?(flood, &Process.alive?/1)
  end

  test "T09 accepted peers are still limited by max_connections", ctx do
    {_, port} = listener(ctx, allow([@local, @other]), max_connections: 1)
    first = raw(ctx, port, @local)
    assert {:ok, _} = exchange(first)
    assert_receive {:accept, {@local, _}, owner}

    second = raw(ctx, port, @other)
    assert {:ok, {:peer_closed, 4, "server full"}} = Quicx.wait_closed(second, 1_000)
    assert {:ok, _} = exchange(first)

    monitor = Process.monitor(owner)
    :ok = Quicx.close(first)
    assert_receive {:DOWN, ^monitor, :process, ^owner, _}, 1_000
    assert {:ok, _} = exchange(raw(ctx, port, @other))
  end

  test "T09 a callback can count connections by the process that runs it", ctx do
    registry = Module.concat(__MODULE__, "Registry#{System.unique_integer([:positive])}")
    start_supervised!({Registry, keys: :duplicate, name: registry})
    {_, port} = listener(ctx, {OnePerAddress, registry})

    first = raw(ctx, port, @other)
    assert {:ok, _} = exchange(first)
    second = raw(ctx, port, @other)
    assert {:ok, {:peer_closed, 5, ""}} = Quicx.wait_closed(second, 1_000)

    # Another address is unaffected, and so is the connection that came first.
    assert {:ok, _} = Doqx.resolve(connect(ctx, port), "example.test", :a)
    assert {:ok, _} = exchange(first)

    [{owner, _}] = Registry.lookup(registry, @other)
    monitor = Process.monitor(owner)
    :ok = Quicx.close(first)
    assert_receive {:DOWN, ^monitor, :process, ^owner, _}, 1_000
    assert {:ok, _} = exchange(raw(ctx, port, @other))
  end

  test "T09 a callback that fails rejects the peer and is logged without its address", ctx do
    for {fun, message} <- [
          {fn peer -> raise "secret #{inspect(peer)}" end, "raised RuntimeError"},
          {fn peer -> exit({:secret, peer}) end, "exited"},
          {fn peer -> throw({:secret, peer}) end, "threw a value"},
          {fn peer -> {:secret, peer} end, "returned an invalid value"},
          {fn _ -> true end, "returned an invalid value"},
          {fn peer -> Map.fetch!(peer, :secret) end, "raised BadMapError"}
        ] do
      {listener, port} = listener(ctx, {Acceptor, {self(), fun}})

      log =
        capture_log(fn ->
          conn = raw(ctx, port, @other)
          assert {:ok, {:peer_closed, 5, ""}} = Quicx.wait_closed(conn, 1_000)
          assert_receive {:accept, _, pid}
          monitor = Process.monitor(pid)
          assert_receive {:DOWN, ^monitor, :process, ^pid, _}, 1_000
        end)

      assert log =~ "Doqx acceptor Doqx.AcceptTest.Acceptor #{message}"
      refute log =~ "secret"
      refute log =~ "127, 0, 0"
      refute log =~ "127.0.0"
      assert {:ok, %{connections: 0}} = Doqx.Listener.stats(listener)
    end

    refute_received :handler
  end

  test "T09 the callback sees IPv6 peers, and IPv4 peers of an IPv6 listener as mapped", ctx do
    loopback = {0, 0, 0, 0, 0, 0, 0, 1}
    {_, port} = listener(ctx, allow([loopback]), ip: loopback)
    client = connect(ctx, port, bootstrap_ip: loopback)
    assert {:ok, _} = Doqx.resolve(client, "example.test", :a)
    assert_receive {:accept, {^loopback, _}, _}

    {_, port} = listener(ctx, allow([loopback]), ip: {0, 0, 0, 0, 0, 0, 0, 0})
    assert {:ok, _} = Doqx.resolve(connect(ctx, port, bootstrap_ip: loopback), "a.test", :a)
    conn = raw(ctx, port, @other)
    assert {:ok, {:peer_closed, 5, ""}} = Quicx.wait_closed(conn, 1_000)
    assert_receive {:accept, {{0, 0, 0, 0, 0, 0xFFFF, 0x7F00, 2}, _}, _}
  end

  test "T09 the option is checked, and optional", ctx do
    for invalid <- [Acceptor, {Handler, nil}, {:no_such_module, nil}, {"Acceptor", nil}, :all] do
      assert {:error, %Error{kind: :invalid_options, option: :accept}} =
               Doqx.Listener.start_link(listener_options(ctx, invalid))
    end

    {_, port} = listener(ctx, nil)
    assert {:ok, _} = Doqx.resolve(connect(ctx, port), "example.test", :a)
  end

  defp allow(addresses) do
    {Acceptor, {self(), fn {ip, _} -> if ip in addresses, do: :ok, else: :reject end}}
  end

  defp reconnect(ctx, endpoint, port) do
    with {:ok, conn} <-
           Quicx.connect(endpoint, @local, port, alpn: ["doq"], cacertfile: ctx.ca),
         do: Quicx.wait_closed(conn, :infinity)

    reconnect(ctx, endpoint, port)
  end

  defp exchange(conn) do
    with {:ok, stream} <- Quicx.open_stream(conn, :bidi),
         :ok <- Quicx.send(stream, Peer.frame(query()), fin: true),
         do: {:ok, Peer.read!(stream)}
  end

  defp raw(ctx, port, ip) do
    {:ok, endpoint} = Quicx.open_client(ip: ip)

    assert {:ok, conn} =
             Quicx.connect(endpoint, @local, port, alpn: ["doq"], cacertfile: ctx.ca)

    conn
  end

  defp connect(ctx, port, extra \\ []) do
    assert {:ok, client} = Doqx.connect("localhost", Keyword.merge(options(ctx, port), extra))
    client
  end

  defp options(ctx, port), do: [bootstrap_ip: @local, port: port, ca_file: ctx.ca]

  defp listener(ctx, accept, extra \\ []) do
    listener =
      start_supervised!(
        Supervisor.child_spec(
          {Doqx.Listener, Keyword.merge(listener_options(ctx, accept), extra)},
          id: make_ref(),
          restart: :temporary
        )
      )

    assert {:ok, {_, port}} = Doqx.Listener.sockname(listener)
    {listener, port}
  end

  defp listener_options(ctx, accept) do
    [
      port: 0,
      certfile: ctx.cert,
      keyfile: ctx.key,
      handler: {Handler, self()},
      accept: accept
    ]
  end

  defp query, do: %Message{rd: true, questions: [%Question{name: "example.test.", type: :a}]}
end
