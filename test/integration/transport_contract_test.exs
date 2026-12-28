defmodule Doqx.TransportContractTest do
  use ExUnit.Case, async: true

  setup_all do
    Doqx.TestCertificates.create()
  end

  test "T01 Doqx defaults to port 853 and rejects port 53 and TLS overrides", ctx do
    assert {:ok, %{port: 853}} = Doqx.Options.client(host: "localhost")

    assert {:ok, %{port: 853, ip: {127, 0, 0, 1}}} =
             Doqx.Options.listener(
               certfile: ctx.cert,
               keyfile: ctx.key,
               handler: {__MODULE__, nil}
             )

    assert {:error, %Doqx.Error{kind: :invalid_options}} = Doqx.connect("localhost", port: 53)

    assert {:error, %Doqx.Error{kind: :invalid_options}} =
             Doqx.connect("localhost", verify: :none)

    assert {:error, %Doqx.Error{kind: :invalid_options}} =
             Doqx.Listener.start_link(
               port: 53,
               certfile: ctx.cert,
               keyfile: ctx.key,
               handler: {__MODULE__, nil}
             )
  end

  def handle_query(_query, _context, _state), do: {:error, :refused}

  test "T01 verified bootstrap and ALPN, wrong name and handshake negotiation", ctx do
    {endpoint, port} = listener(ctx)
    assert {:ok, conn} = connect(ctx, port)
    assert {:ok, "doq"} = Quicx.negotiated_protocol(conn)
    assert :ok = Quicx.close(conn, 0, "")
    assert {:error, {:tls, _}} = connect(ctx, port, server_name: "wrong.test")
    assert {:error, {:tls, _}} = connect(ctx, port, cacertfile: nil)
    assert {:error, {:tls, _}} = connect(ctx, port, alpn: ["other"])
    assert {:error, :invalid_options} = connect(ctx, port, alpn: [])
    {expired, expired_port} = listener(%{ctx | cert: Path.join(ctx.dir, "expired.pem")})
    assert {:error, {:tls, _}} = connect(ctx, expired_port)
    assert :ok = Quicx.close(expired)
    assert :ok = Quicx.close(endpoint)
  end

  test "T02/T03 two streams, passive reads, separate FIN, reset and STOP before FIN", ctx do
    {endpoint, port} = listener(ctx)
    assert {:ok, client} = connect(ctx, port)
    assert {:ok, server} = Quicx.accept(endpoint, 1_000)
    assert {:ok, a} = Quicx.open_stream(client, :bidi, 1_000)
    assert {:ok, b} = Quicx.open_stream(client, :bidi, 1_000)
    assert {a.id, b.id} == {0, 4}
    assert :ok = Quicx.send(a, "first")
    assert :ok = Quicx.send(b, "second", fin: true)

    assert {:ok, %{id: 0, direction: :bidi, initiator: :client} = sa} =
             Quicx.accept_stream(server, 1_000)

    assert {:ok, sb} = Quicx.accept_stream(server, 1_000)
    assert {:ok, "first"} = Quicx.recv(sa, 0)
    assert {:error, :timeout} = Quicx.recv(sa, 0, 20)
    assert :ok = Quicx.finish(a)
    assert :eof = Quicx.recv(sa, 0)
    assert {:ok, "second"} = Quicx.recv(sb, 0)
    assert :eof = Quicx.recv(sb, 0)
    assert :ok = Quicx.stop_sending(b, 3)
    assert {:error, {:stopped, 3}} = Quicx.wait_delivered(sb, 1_000)
    assert :ok = Quicx.reset(sa, 1)
    assert {:error, {:reset, 1}} = Quicx.recv(a, 0)
    assert {:error, :timeout} = Quicx.open_stream(server, :uni, 20)
    assert {:error, :timeout} = Quicx.open_stream(server, :bidi, 20)
    assert :ok = Quicx.setopts(server, notify_close: true)
    assert :ok = Quicx.close(client, 0, "")
    assert_receive {:quicx, ^server, {:closed, {:peer_closed, 0, ""}}}, 1_000
  end

  test "T05 notify_stop reports STOP after completed send delivery", ctx do
    {endpoint, port} = listener(ctx)
    assert {:ok, client} = connect(ctx, port)
    assert {:ok, server} = Quicx.accept(endpoint, 1_000)
    assert {:ok, stream} = Quicx.open_stream(client, :bidi)
    assert :ok = Quicx.setopts(stream, notify_stop: true)
    assert :ok = Quicx.send(stream, "query", fin: true)
    assert {:ok, peer} = Quicx.accept_stream(server, 1_000)
    assert :ok = Quicx.wait_delivered(stream, 1_000)

    assert :ok = Quicx.stop_sending(peer, 3)
    assert_receive {:quicx, ^stream, {:stopped, 3}}, 1_000
    assert :ok = Quicx.send(peer, "response", fin: true)
    assert {:ok, "response"} = Quicx.recv(stream, 0)
    assert :eof = Quicx.recv(stream, 0)
    assert :ok = Quicx.wait_delivered(stream, 1_000)
    assert :ok = Quicx.close(client, 0, "")
    assert :ok = Quicx.close(endpoint)
  end

  defp listener(ctx) do
    assert {:ok, endpoint} =
             Quicx.listen(0,
               ip: {127, 0, 0, 1},
               alpn: ["doq"],
               certfile: ctx.cert,
               keyfile: ctx.key
             )

    assert {:ok, {{127, 0, 0, 1}, port}} = Quicx.sockname(endpoint)
    {endpoint, port}
  end

  defp connect(ctx, port, overrides \\ []) do
    opts = [
      server_name: "localhost",
      cacertfile: ctx.ca,
      alpn: ["doq"],
      max_streams: 0,
      timeout: 5_000
    ]

    Quicx.connect({127, 0, 0, 1}, port, Keyword.merge(opts, overrides))
  end
end
