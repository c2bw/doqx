defmodule Doqx.TelemetryTest do
  use ExUnit.Case, async: false

  alias Doqx.Message

  defmodule Handler do
    @behaviour Doqx.Handler

    @impl true
    def handle_query(query, _context, _state) do
      Process.sleep(20)
      {:ok, Message.reply(query)}
    end
  end

  defmodule Nobody do
    @behaviour Doqx.Acceptor

    @impl true
    def accept(_peer, _state), do: :reject
  end

  def forward([:doqx, scope, :stop], measurements, metadata, test),
    do: send(test, {scope, metadata, measurements})

  test "durations are in native time units" do
    ctx = Doqx.TestCertificates.create()
    events = for scope <- [:connection, :query, :handler], do: [:doqx, scope, :stop]
    :ok = :telemetry.attach_many(__MODULE__, events, &__MODULE__.forward/4, self())
    on_exit(fn -> :telemetry.detach(__MODULE__) end)

    listener =
      start_supervised!(
        {Doqx.Listener, port: 0, certfile: ctx.cert, keyfile: ctx.key, handler: {Handler, nil}}
      )

    {:ok, {_, port}} = Doqx.Listener.sockname(listener)
    started = System.monotonic_time()

    assert {:ok, client} =
             Doqx.connect("localhost",
               bootstrap_ip: {127, 0, 0, 1},
               port: port,
               ca_file: ctx.ca
             )

    assert {:ok, _} = Doqx.resolve(client, "example.test", :a)
    assert :ok = Doqx.close(client)

    for {scope, role, minimum} <- [
          {:connection, :client, 0},
          {:handler, :server, 20},
          {:query, :server, 20},
          {:query, :client, 20},
          {:connection, :server, 20}
        ] do
      assert_receive {^scope, %{role: ^role}, %{duration: duration, count: 1}}, 1_000
      assert duration > System.convert_time_unit(minimum, :millisecond, :native)
      assert duration > 1_000
      assert duration < System.monotonic_time() - started
    end
  end

  test "a rejected connection has its own outcome" do
    ctx = Doqx.TestCertificates.create()
    name = [:doqx, :connection, :stop]
    :ok = :telemetry.attach(__MODULE__, name, &__MODULE__.forward/4, self())
    on_exit(fn -> :telemetry.detach(__MODULE__) end)

    listener =
      start_supervised!(
        {Doqx.Listener,
         port: 0,
         certfile: ctx.cert,
         keyfile: ctx.key,
         handler: {Handler, nil},
         accept: {Nobody, nil}}
      )

    {:ok, {_, port}} = Doqx.Listener.sockname(listener)
    Doqx.connect("localhost", bootstrap_ip: {127, 0, 0, 1}, port: port, ca_file: ctx.ca)
    assert_receive {:connection, %{role: :server, outcome: :rejected}, %{count: 1}}, 1_000
  end
end
