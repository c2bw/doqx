Code.require_file("../../examples/zone.exs", __DIR__)

defmodule Doqx.IndependentClientTest do
  use ExUnit.Case, async: true
  @moduletag :interop
  @peer Path.expand("../../tmp/doqx-interop", __DIR__)

  setup_all do
    assert File.regular?(@peer), "build the pinned peer first as described in guides/interop.md"
    Doqx.TestCertificates.create()
  end

  test "I01 dnsproxy client verifies Doqx listener with and without EDNS", ctx do
    listener =
      start_supervised!(
        {Doqx.Listener,
         port: 0, certfile: ctx.cert, keyfile: ctx.key, handler: {Doqx.Example.Zone, nil}}
      )

    assert {:ok, {{127, 0, 0, 1}, port}} = Doqx.Listener.sockname(listener)

    verify_answers(port, ctx.ca, [])
    {relay, relay_port} = start_relay(port)
    verify_answers(relay_port, ctx.ca, ["noedns"])

    send(relay, {:sizes, self()})
    assert_receive {:server_short_header_sizes, sizes}, 1_000
    assert length(sizes) >= 4
    assert Enum.uniq(sizes) == [1200]
    IO.puts("EDNS-free exchange: #{length(sizes)} server short-header UDP payloads of 1200 bytes")
  end

  defp verify_answers(port, ca, options) do
    assert {output, 0} =
             System.cmd(@peer, ["query", Integer.to_string(port), ca | options],
               stderr_to_stdout: true
             )

    assert output =~ "QUIC ALPN=doq type=1 rcode=0 answers=1 authority=0"
    assert output =~ "QUIC ALPN=doq type=28 rcode=0 answers=1 authority=0"
    assert output =~ "QUIC ALPN=doq type=16 rcode=0 answers=1 authority=0"
    assert output =~ "QUIC ALPN=doq type=1 rcode=3 answers=0 authority=1"
    IO.write(output)
  end

  defp start_relay(server_port) do
    parent = self()

    relay =
      start_supervised!(
        {Task,
         fn ->
           {:ok, socket} = :gen_udp.open(0, [:binary, active: true, ip: {127, 0, 0, 1}])
           {:ok, port} = :inet.port(socket)
           send(parent, {:relay_ready, self(), port})
           relay_packets(socket, server_port, nil, [])
         end}
      )

    assert_receive {:relay_ready, ^relay, port}, 1_000
    {relay, port}
  end

  defp relay_packets(socket, server_port, client_port, sizes) do
    receive do
      {:udp, ^socket, ip, ^server_port, packet} ->
        :ok = :gen_udp.send(socket, ip, client_port, packet)

        # The QUIC Header Form bit distinguishes short headers from handshake packets.
        sizes =
          if match?(<<0::1, _::bitstring>>, packet), do: [byte_size(packet) | sizes], else: sizes

        relay_packets(socket, server_port, client_port, sizes)

      {:udp, ^socket, ip, source_port, packet} ->
        :ok = :gen_udp.send(socket, ip, server_port, packet)
        relay_packets(socket, server_port, source_port, sizes)

      {:sizes, caller} ->
        send(caller, {:server_short_header_sizes, sizes})
        relay_packets(socket, server_port, client_port, sizes)
    end
  end
end
