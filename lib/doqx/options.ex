defmodule Doqx.Options do
  @moduledoc false

  alias Doqx.Error

  @common [
    port: 853,
    max_in_flight: 32,
    max_payload: 65_535,
    idle_timeout: 30_000,
    fin_grace: 1_000
  ]
  @client @common ++
            [
              host: nil,
              bootstrap_ip: nil,
              ca_file: nil,
              connect_timeout: 5_000,
              timeout: 5_000,
              keep_alive_interval: nil,
              name: nil
            ]
  @listener @common ++
              [
                name: nil,
                ip: {127, 0, 0, 1},
                certfile: nil,
                keyfile: nil,
                handler: nil,
                accept: nil,
                max_connections: 128,
                max_pending_handshakes: 128,
                max_global: 512,
                handshake_timeout: 5_000,
                read_timeout: 5_000,
                handler_timeout: 2_000,
                write_timeout: 5_000,
                drain_timeout: 5_000
              ]

  def client(opts), do: validate(opts, @client, &(common(&1) ++ client_checks(&1)))
  def listener(opts), do: validate(opts, @listener, &(common(&1) ++ listener_checks(&1)))

  def query(opts, defaults) do
    validate(opts, defaults, &[timeout: is_nil(&1.timeout) or time?(&1.timeout)])
  end

  # Each check pairs an option with whether its value is valid.
  defp common(config) do
    [
      max_in_flight: config.max_in_flight in 1..1024,
      max_payload: config.max_payload in 468..65_535,
      idle_timeout: time?(config.idle_timeout),
      fin_grace: time?(config.fin_grace),
      name: name?(config.name)
    ]
  end

  defp client_checks(config) do
    [
      host: host?(config.host),
      port: port?(config.port, 1),
      bootstrap_ip: optional?(config.bootstrap_ip, &ip?/1),
      ca_file: optional?(config.ca_file, &path?/1),
      connect_timeout: time?(config.connect_timeout),
      timeout: time?(config.timeout),
      keep_alive_interval: optional?(config.keep_alive_interval, &(&1 in 100..300_000))
    ]
  end

  defp listener_checks(config) do
    [
      port: port?(config.port, 0),
      ip: ip?(config.ip),
      certfile: path?(config.certfile),
      keyfile: path?(config.keyfile),
      handler: callback?(config.handler, :handle_query, 3),
      accept: optional?(config.accept, &callback?(&1, :accept, 2)),
      max_connections: config.max_connections in 1..100_000,
      max_pending_handshakes: config.max_pending_handshakes in 1..65_535,
      max_global: config.max_global in 1..100_000,
      handshake_timeout: time?(config.handshake_timeout),
      read_timeout: time?(config.read_timeout),
      handler_timeout: time?(config.handler_timeout),
      write_timeout: time?(config.write_timeout),
      drain_timeout: time?(config.drain_timeout)
    ]
  end

  def client_transport(config) do
    extra = if config.ca_file, do: [cacertfile: config.ca_file], else: []

    transport(config, 0) ++
      extra ++
      [
        verify: :peer,
        server_name: config.host,
        timeout: config.connect_timeout,
        keep_alive_interval: config.keep_alive_interval
      ]
  end

  def listener_transport(config) do
    transport(config, config.max_in_flight) ++
      [
        ip: config.ip,
        certfile: config.certfile,
        keyfile: config.keyfile,
        # EDNS-free requests require padding at the QUIC layer.
        padding: 1200,
        handshake_timeout: config.handshake_timeout,
        max_pending_handshakes: config.max_pending_handshakes
      ]
  end

  defp transport(config, credits) do
    [
      alpn: ["doq"],
      datagrams: false,
      early_data: false,
      max_uni_streams: 0,
      max_bidi_streams: credits,
      stream_window: config.max_payload + 2,
      connection_window: max(65_537, config.max_payload * min(config.max_in_flight, 16)),
      max_idle_timeout: config.idle_timeout
    ]
    |> Keyword.update!(:stream_window, &max(&1, 1024))
  end

  def named_options(nil), do: []
  def named_options(name), do: [name: name]

  defp validate(opts, defaults, checks) do
    with true <- Keyword.keyword?(opts),
         [] <- opts -- Enum.uniq_by(opts, &elem(&1, 0)),
         {:ok, opts} <- Keyword.validate(opts, defaults),
         config = Map.new(opts),
         nil <- Enum.find(checks.(config), fn {_, valid?} -> not valid? end) do
      {:ok, config}
    else
      false -> {:error, Error.invalid_option(nil)}
      [{repeated, _} | _] -> {:error, Error.invalid_option(repeated)}
      {:error, [unknown | _]} -> {:error, Error.invalid_option(unknown)}
      {invalid, _} -> {:error, Error.invalid_option(invalid)}
    end
  end

  defp name?(nil), do: true
  defp name?(name) when is_atom(name), do: name not in [true, false]
  defp name?({:global, _}), do: true
  defp name?({:via, module, _}), do: is_atom(module)
  defp name?(_), do: false

  defp optional?(nil, _), do: true
  defp optional?(value, fun), do: fun.(value)

  defp host?(host) when is_binary(host) and byte_size(host) in 1..253 do
    Enum.all?(
      :binary.bin_to_list(host),
      &(&1 in ?a..?z or &1 in ?A..?Z or &1 in ?0..?9 or &1 in [?., ?-, ?:])
    )
  end

  defp host?(host), do: ip?(host)
  defp ip?(ip), do: :inet.is_ip_address(ip)
  defp time?(n), do: n in 1..300_000
  defp port?(port, min), do: is_integer(port) and port >= min and port <= 65_535 and port != 53

  defp path?(path),
    do: is_binary(path) and byte_size(path) in 1..4096 and :binary.match(path, <<0>>) == :nomatch

  defp callback?({module, _}, function, arity) when is_atom(module),
    do: Code.ensure_loaded?(module) and function_exported?(module, function, arity)

  defp callback?(_, _, _), do: false
end
