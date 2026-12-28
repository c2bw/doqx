[dir | args] = System.argv()
port = args |> List.first("8853") |> String.to_integer()

{:ok, client} =
  Doqx.connect("localhost",
    bootstrap_ip: {127, 0, 0, 1},
    ca_file: Path.join(dir, "ca.pem"),
    port: port
  )

try do
  [:a, :aaaa]
  |> Task.async_stream(&Doqx.resolve(client, "example.test", &1), ordered: false)
  |> Enum.each(fn {:ok, result} -> IO.inspect(result) end)
after
  Doqx.close(client)
end
