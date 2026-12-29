# DoQx

DNS over QUIC ([RFC 9250](https://www.rfc-editor.org/rfc/rfc9250.html)) for
Elixir: an authenticated client and a supervised listener, built on
[Quicx](https://hex.pm/packages/quicx).

```elixir
{:ok, client} = Doqx.connect("dns.adguard-dns.com")
{:ok, message} = Doqx.resolve(client, "example.com", :a)
message.answers
```

* **One connection, many queries:** concurrent callers share a QUIC connection,
  and each query has its own stream.
* **Encrypted and authenticated:** the client always verifies the server's
  certificate and name.
* **Bounded:** deadlines and limits cover queries, handlers, connections and
  message sizes. Abandoned queries are cancelled on both sides.
* **Padded:** EDNS and QUIC padding obscure message sizes.
* **Your own answers:** the listener passes decoded queries to a handler module.

## Installation

```elixir
def deps do
  [
    {:doqx, "~> 0.1.2"}
  ]
end
```

DoQx needs Elixir 1.17, Erlang/OTP 27 and a platform supported by Quicx.

## Client

`Doqx.connect/2` takes the resolver's name, which its certificate must match:

```elixir
{:ok, client} =
  Doqx.connect("dns.example.net",
    bootstrap_ip: {192, 0, 2, 53},
    ca_file: "/etc/ssl/private-ca.pem"
  )

Doqx.resolve(client, "example.com", :aaaa, timeout: 2_000)
Doqx.close(client)
```

`:bootstrap_ip` sets the address to dial, so the resolver's own name needs no
DNS lookup. `:ca_file` replaces the platform's trusted roots. The default port
is 853.

Every DNS response is `{:ok, %Doqx.Message{}}`, including NXDOMAIN, REFUSED and
SERVFAIL, so check `rcode`. Transport and local failures are
`{:error, %Doqx.Error{}}`. Failed queries are not retried, and there is no
fallback to another protocol.

A client from `Doqx.connect/2` ends with its connection, or when the process
that created it exits. For a long-lived client, supervise one and give it a name:

```elixir
children = [
  {Doqx.Client, name: MyResolver, host: "dns.example.net"}
]

Doqx.resolve(MyResolver, "example.com", :a)
```

It connects when it starts and, if the connection is lost, again on the next
query. Connections close after 30 idle seconds by default. Set
`:keep_alive_interval` to hold one open.

## Listener

```elixir
defmodule MyApp.Zone do
  @behaviour Doqx.Handler

  @impl true
  def handle_query(%{questions: [%{name: "example.test.", type: :a}]} = query, _context, _state) do
    record = %Doqx.Record{name: "example.test.", type: :a, ttl: 60, data: {192, 0, 2, 1}}
    {:ok, Doqx.Message.reply(query, aa: true, answers: [record])}
  end

  def handle_query(_query, _context, _state), do: {:error, :refused}
end

children = [
  {Doqx.Listener,
   ip: {0, 0, 0, 0},
   port: 853,
   certfile: "/etc/doq/server.pem",
   keyfile: "/etc/doq/server-key.pem",
   handler: {MyApp.Zone, nil}}
]
```

The listener binds to `127.0.0.1` unless you set `:ip`. It does no recursive
resolution or caching. A handler that crashes or runs too long produces
SERVFAIL, and crashes are logged. After renewing the certificate files, call
`Doqx.Listener.reload_certs/1` to use them without a restart.

Every host that can reach the port can connect and take up a connection. To serve only
some of them, or to limit connections per address, set `:accept` to a
`Doqx.Acceptor`:

```elixir
defmodule MyApp.LocalOnly do
  @behaviour Doqx.Acceptor

  @impl true
  def accept({{10, _, _, _}, _port}, _state), do: :ok
  def accept(_peer, _state), do: :reject
end

{Doqx.Listener, accept: {MyApp.LocalOnly, nil}, ...}
```

## Supported DNS

* Standard queries with one question and one response.
* Typed A, AAAA, NS, CNAME, SOA, PTR, MX, TXT, SRV and DNAME records. Other
  types use numbers and raw data. Names inside the data of older types such as RP and
  AFSDB are written out in full, so the data can be copied to another message.
* EDNS(0).

Zone transfers, other operations, signed messages (TSIG and SIG), session
resumption and 0-RTT are not supported. Decoded names end with a dot. Inside a
label, `\.` is a dot, `\\` a backslash and `\DDD` any other byte that is not
printable ASCII. Convert internationalized names to their ASCII form first.
DNSSEC records are passed through but not validated.

To handle DNS messages from other transports, such as UDP or TCP, use
`Doqx.DNS.Codec`.

## Example

The repository includes a demo that runs both roles on loopback. It needs
OpenSSL for temporary certificates:

```sh
mix deps.get
certs=$(mktemp -d)
sh examples/certificates.sh "$certs"
mix run examples/demo.exs "$certs"
rm -r "$certs"
```

## Guides

* [Architecture](guides/architecture.md): processes, cancellation and error scope
* [Operations](guides/operations.md): options, limits, telemetry and measurements
* [Compliance](guides/compliance.md): RFC requirements and how each is tested
* [Interoperability](guides/interop.md): tests against dnsproxy

## License

MIT
