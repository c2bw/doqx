Code.require_file("zone.exs", __DIR__)
[dir] = System.argv()

{:ok, supervisor} =
  Supervisor.start_link(
    [
      {Doqx.Listener,
       port: 0,
       certfile: Path.join(dir, "server.pem"),
       keyfile: Path.join(dir, "server-key.pem"),
       handler: {Doqx.Example.Zone, nil}}
    ],
    strategy: :one_for_one
  )

try do
  [{_, listener, _, _}] = Supervisor.which_children(supervisor)
  {:ok, {{127, 0, 0, 1}, port}} = Doqx.Listener.sockname(listener)

  {:ok, client} =
    Doqx.connect("localhost",
      bootstrap_ip: {127, 0, 0, 1},
      port: port,
      ca_file: Path.join(dir, "ca.pem")
    )

  try do
    [:a, :aaaa]
    |> Task.async_stream(&Doqx.resolve(client, "example.test", &1), ordered: false)
    |> Enum.each(fn {:ok, {:ok, response}} -> IO.inspect(response.answers) end)
  after
    Doqx.close(client)
  end
after
  Supervisor.stop(supervisor)
end
