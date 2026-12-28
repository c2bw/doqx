Code.require_file("../../examples/zone.exs", __DIR__)

defmodule Doqx.SoakTest do
  use ExUnit.Case, async: false
  @moduletag :soak

  test "concurrent mixed requests drain twice and release all admission reservations" do
    ctx = Doqx.TestCertificates.create()

    listener =
      start_supervised!(
        Supervisor.child_spec(
          {Doqx.Listener,
           port: 0, certfile: ctx.cert, keyfile: ctx.key, handler: {Doqx.Example.Zone, nil}},
          id: :soak_listener
        )
      )

    assert {:ok, {_, port}} = Doqx.Listener.sockname(listener)

    for _run <- 1..2 do
      assert {:ok, client} =
               Doqx.connect("localhost",
                 bootstrap_ip: {127, 0, 0, 1},
                 ca_file: ctx.ca,
                 port: port
               )

      for _batch <- 1..32 do
        1..32
        |> Task.async_stream(
          fn i ->
            {name, type, rcode} =
              case rem(i, 4) do
                0 -> {"example.test", :a, :noerror}
                1 -> {"example.test", :aaaa, :noerror}
                2 -> {"example.test", :txt, :noerror}
                3 -> {"missing.test", :a, :nxdomain}
              end

            assert {:ok, %{rcode: ^rcode} = message} = Doqx.resolve(client, name, type)

            case rcode do
              :nxdomain -> assert %{answers: [], authority: [%{type: :soa}]} = message
              :noerror -> assert %{answers: [%{type: ^type}]} = message
            end
          end,
          max_concurrency: 32,
          timeout: 5_000
        )
        |> Enum.each(fn result -> assert {:ok, _} = result end)
      end

      monitor = Process.monitor(client)
      assert :ok = Doqx.close(client)
      assert_receive {:DOWN, ^monitor, :process, ^client, :normal}, 1_000
      assert_admission_empty(listener, System.monotonic_time(:millisecond) + 1_000)
    end

    assert :ok = stop_supervised(:soak_listener)
  end

  defp assert_admission_empty(listener, deadline) do
    %{admission: admission} = :sys.get_state(listener)
    {_, workers} = :sys.get_state(admission)

    unless MapSet.size(workers) == 0 do
      assert System.monotonic_time(:millisecond) < deadline
      Process.sleep(1)
      assert_admission_empty(listener, deadline)
    end
  end
end
