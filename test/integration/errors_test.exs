defmodule Doqx.ErrorsTest do
  use ExUnit.Case, async: true

  alias Doqx.{Error, Message}

  defmodule Handler do
    @behaviour Doqx.Handler

    @impl true
    def handle_query(query, _context, _state), do: {:ok, Message.reply(query)}
  end

  setup_all do
    Doqx.TestCertificates.create()
  end

  test "invalid options are named", ctx do
    listener = listener_opts(ctx)

    for {result, option} <- [
          {Doqx.connect("localhost", timeot: 1), :timeot},
          {Doqx.connect("localhost", port: 53), :port},
          {Doqx.connect("localhost", timeout: 1, timeout: 2), :timeout},
          {Doqx.connect("localhost", host: "other"), :host},
          {Doqx.connect("not a host"), :host},
          {Doqx.connect("localhost", idle_timeout: 0), :idle_timeout},
          {Doqx.connect("localhost", [:port]), nil},
          {Doqx.Listener.start_link(Keyword.delete(listener, :certfile)), :certfile},
          {Doqx.Listener.start_link(Keyword.put(listener, :handler, {Missing, nil})), :handler},
          {Doqx.Listener.start_link(Keyword.put(listener, :max_global, 0)), :max_global},
          {Doqx.resolve(self(), "a.test", :a, timeout: 0), :timeout},
          {Doqx.resolve(self(), "a.test", :a, clas: :in), :clas}
        ] do
      assert {:error, %Error{kind: :invalid_options, option: ^option} = error} = result
      if option, do: assert(Exception.message(error) =~ inspect(option))
    end
  end

  test "bind failures give the system's reason", ctx do
    {:ok, socket} = :gen_udp.open(0, ip: {127, 0, 0, 1})
    {:ok, port} = :inet.port(socket)

    assert {:error, %Error{kind: :transport, stage: :listen, reason: :eaddrinuse}} =
             start(listener_opts(ctx, port: port))

    # TEST-NET-1 is never a local address.
    assert {:error, %Error{kind: :transport, stage: :listen, reason: :eaddrnotavail}} =
             start(listener_opts(ctx, ip: {192, 0, 2, 1}))

    # The same for an IPv6 documentation address.
    assert {:error, %Error{kind: :transport, stage: :listen, reason: reason}} =
             start(listener_opts(ctx, ip: {0x2001, 0xDB8, 0, 0, 0, 0, 0, 1}))

    assert reason in [:eaddrnotavail, :eafnosupport]
  end

  test "certificate and lookup failures give their cause", ctx do
    junk = Path.join(ctx.dir, "junk.pem")
    File.write!(junk, "junk")

    for {extra, reason} <- [
          {[certfile: "/missing.pem"], :cert_unreadable},
          {[keyfile: junk], :key_invalid},
          {[keyfile: Path.join(ctx.dir, "ca-key.pem")], :key_mismatch}
        ] do
      assert {:error, %Error{kind: :tls, stage: :listen, reason: ^reason}} =
               start(listener_opts(ctx, extra))
    end

    listener = start_supervised!({Doqx.Listener, listener_opts(ctx)})
    {:ok, {_, port}} = Doqx.Listener.sockname(listener)
    opts = [bootstrap_ip: {127, 0, 0, 1}, port: port]

    assert {:error, %Error{kind: :tls, stage: :connect, reason: :unknown_ca}} =
             Doqx.connect("localhost", opts)

    assert {:error, %Error{kind: :tls, stage: :connect, reason: :bad_certificate}} =
             Doqx.connect("wrong.test", [ca_file: ctx.ca] ++ opts)

    assert {:error, %Error{kind: :transport, stage: :connect, reason: :host_lookup_failed}} =
             Doqx.connect("doqx.invalid", [])
  end

  # Starting from another process keeps the failed start from exiting the test.
  defp start(opts) do
    Task.async(fn ->
      Process.flag(:trap_exit, true)
      Doqx.Listener.start_link(opts)
    end)
    |> Task.await()
  end

  defp listener_opts(ctx, extra \\ []) do
    [port: 0, certfile: ctx.cert, keyfile: ctx.key, handler: {Handler, nil}]
    |> Keyword.merge(extra)
  end
end
