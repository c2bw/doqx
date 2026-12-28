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
                max_connections: 128,
                max_pending_handshakes: 128,
                max_global: 512,
                handshake_timeout: 5_000,
                read_timeout: 5_000,
                handler_timeout: 2_000,
                write_timeout: 5_000,
                drain_timeout: 5_000
              ]

  def client(opts) do
    with {:ok, opts} <- validate(opts, @client),
         true <-
           port?(opts.port, 1) and host?(opts.host) and optional?(opts.bootstrap_ip, &ip?/1) and
             optional?(opts.ca_file, &path?/1) and time?(opts.connect_timeout) and
             time?(opts.timeout) and
             optional?(opts.keep_alive_interval, &(&1 in 100..300_000)) do
      {:ok, opts}
    else
      _ -> invalid()
    end
  end

  def listener(opts) do
    with {:ok, opts} <- validate(opts, @listener),
         true <-
           port?(opts.port, 0) and ip?(opts.ip) and path?(opts.certfile) and path?(opts.keyfile) and
             handler?(opts.handler) and opts.max_connections in 1..100_000 and
             opts.max_pending_handshakes in 1..65_535 and opts.max_global in 1..100_000 and
             Enum.all?(
               [
                 opts.handshake_timeout,
                 opts.read_timeout,
                 opts.handler_timeout,
                 opts.write_timeout,
                 opts.drain_timeout
               ],
               &time?/1
             ) do
      {:ok, opts}
    else
      _ -> invalid()
    end
  end

  def query(opts, defaults) do
    with true <- Keyword.keyword?(opts) and unique?(opts),
         true <- not Keyword.has_key?(opts, :timeout) or time?(opts[:timeout]),
         {:ok, opts} <- Keyword.validate(opts, defaults) do
      {:ok, opts}
    else
      _ -> invalid()
    end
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

  defp validate(opts, defaults) do
    with true <- Keyword.keyword?(opts) and unique?(opts),
         {:ok, opts} <- Keyword.validate(opts, defaults),
         config = Map.new(opts),
         true <-
           config.max_in_flight in 1..1024 and config.max_payload in 468..65_535 and
             time?(config.idle_timeout) and time?(config.fin_grace) and name?(config.name) do
      {:ok, config}
    else
      _ -> :error
    end
  end

  defp name?(nil), do: true
  defp name?(name) when is_atom(name), do: name not in [true, false]
  defp name?({:global, _}), do: true
  defp name?({:via, module, _}), do: is_atom(module)
  defp name?(_), do: false

  defp unique?(opts), do: length(opts) == map_size(Map.new(opts))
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

  defp handler?({module, _}) when is_atom(module),
    do: Code.ensure_loaded?(module) and function_exported?(module, :handle_query, 3)

  defp handler?(_), do: false
  defp invalid, do: {:error, Error.new(:invalid_options, :options, :invalid_options)}
end
