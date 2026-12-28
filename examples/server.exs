Code.require_file("zone.exs", __DIR__)

[dir | args] = System.argv()
port = args |> List.first("8853") |> String.to_integer()

{:ok, supervisor} =
  Supervisor.start_link(
    [
      {Doqx.Listener,
       port: port,
       certfile: Path.join(dir, "server.pem"),
       keyfile: Path.join(dir, "server-key.pem"),
       handler: {Doqx.Example.Zone, nil}}
    ],
    strategy: :one_for_one
  )

[{_, listener, _, _}] = Supervisor.which_children(supervisor)
{:ok, {ip, port}} = Doqx.Listener.sockname(listener)
IO.puts("DoQ listening on #{:inet.ntoa(ip)}:#{port}. Press Enter to stop.")
IO.gets("")
Supervisor.stop(supervisor)
