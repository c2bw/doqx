defmodule Doqx.IndependentServerTest do
  use ExUnit.Case, async: true
  @moduletag :interop
  @peer Path.expand("../../tmp/doqx-interop", __DIR__)

  setup_all do
    assert File.regular?(@peer), "build the pinned peer first as described in guides/interop.md"
    Doqx.TestCertificates.create()
  end

  test "I01 Doqx client queries dnsproxy over authenticated DoQ", ctx do
    peer =
      Port.open({:spawn_executable, @peer}, [
        :binary,
        :exit_status,
        {:line, 1024},
        args: ["serve", ctx.cert, ctx.key]
      ])

    assert_receive {^peer, {:data, {:eol, "READY " <> port}}}, 5_000

    assert {:ok, client} =
             Doqx.connect("localhost",
               bootstrap_ip: {127, 0, 0, 1},
               ca_file: ctx.ca,
               port: String.to_integer(port)
             )

    assert {:ok, %{answers: [%{type: :a, data: {192, 0, 2, 1}}]}} =
             Doqx.resolve(client, "example.test", :a)

    assert {:ok, %{answers: [%{type: :aaaa, data: {0x2001, 0xDB8, 0, 0, 0, 0, 0, 1}}]}} =
             Doqx.resolve(client, "example.test", :aaaa)

    assert {:ok, %{rcode: :nxdomain, answers: [], authority: [%{type: :soa, name: "test."}]}} =
             Doqx.resolve(client, "missing.test", :a)

    assert {:ok, %{rcode: :noerror, answers: [], authority: [%{type: :soa}]}} =
             Doqx.resolve(client, "example.test", :mx)

    assert {:ok, %{answers: [%{type: :txt, data: data}]}} =
             Doqx.resolve(client, "example.test", :txt)

    assert data == List.duplicate(String.duplicate("x", 200), 8)
    assert :ok = Doqx.close(client)
    assert Port.command(peer, "\n")
    assert_receive {^peer, {:exit_status, 0}}, 5_000
  end
end
