# Operations

## Options and defaults

All time limits are milliseconds. Unknown options are rejected. The default
port is UDP 853, with port 53 disallowed. A listener can bind port 0. A client
can override the port and use `:bootstrap_ip` to avoid bootstrap DNS.
The configured host is still the TLS identity. `:ca_file` overrides trust roots.
The listener uses `:certfile` and `:keyfile` and binds to loopback unless
configured with another IP tuple.

| Setting | Default | Scope |
| --- | ---: | --- |
| `:connect_timeout` | 5,000 | Client handshake |
| `:timeout` | 5,000 | One client transaction, overridable at query time |
| `:read_timeout` | 5,000 | Server request and FIN |
| `:handler_timeout` | 2,000 | Server application work |
| `:write_timeout` | 5,000 | Server response and FIN submission |
| `:fin_grace` | 1,000 | Waiting for FIN after a full frame, capped by the read deadline |
| `:idle_timeout` | 30,000 | QUIC idle timeout, negotiated with the peer |
| `:keep_alive_interval` | `nil` | Client only. Sends keep-alives this often, from 100. Must be shorter than the idle timeout of both peers to have effect |
| `:max_in_flight` | 32 | Concurrent transactions per connection |
| `:max_connections` | 128 | Open connections of a listener. With `:accept`, only accepted ones count |
| `:accept` | `nil` | Listener only. A `{module, state}` pair that turns peers away. See below |
| `:max_pending_handshakes` | 128 | Native listener handshake backlog |
| `:handshake_timeout` | 5,000 | Server handshake |
| `:max_global` | 512 | Listener admission across all connections |
| `:max_payload` | 65,535 | DNS bytes excluding the prefix, configurable down to 468 |
| `:drain_timeout` | 5,000 | Listener shutdown and delivery drain budget |

Concurrent calls to a full client owner receive `:overloaded`. A full server
can close an affected connection with `DOQ_EXCESSIVE_LOAD`. Clients can own
separate connections with separate capacities. Connection failure ends all
pending queries. A supervised client reconnects on the next query, and a client
from `Doqx.connect/2` ends. Writes and queries
are never replayed automatically.

The configured QUIC stream receive window is the greater of 1,024 and
`max_payload + 2` bytes. The connection window is the greater of 65,537 and
`max_payload * min(max_in_flight, 16)` bytes. These windows are separate from
BEAM allocations and UDP socket buffers. The DNS codec caps section entries
at 1,024, EDNS options at 256, compression-pointer depth at 16, and expanded
names at 255 wire bytes. A handler's own resource use depends on the
application. Work delegated by the handler to external processes remains the
application's responsibility.

EDNS padding uses 128-byte query and 468-byte response blocks at the DNS
layer. At the top end, 65,535 is the final bucket. A configured smaller
payload limit can reject a message whose next padding bucket exceeds the
limit. An oversized server answer is replaced with a small SERVFAIL when
possible. EDNS UDP size advertisements do not limit DoQ.

The listener uses Quicx's 1,200-byte packet padding for outgoing UDP datagrams.
The policy applies at the connection level and includes ACKs and retransmissions,
so it adds bandwidth overhead even for peers that use EDNS. A peer can still
observe timing and packet count. The client pads outbound queries at the DNS
layer with EDNS.

## Choosing which peers to serve

Without `:accept`, any host that reaches the UDP port can complete a handshake and hold
one of the `:max_connections` places, even if the handler refuses all of its
queries. Enough of them lock out real clients. Restrict the port in a firewall, and
set `:accept` to a `Doqx.Acceptor` to turn other peers away in the listener or to
limit connections per address.

A rejected peer never takes one of the `:max_connections` places. While the callback
runs and the connection closes, it uses separate room for `:max_pending_handshakes`
connections. A listener with `:accept` can therefore have up to
`max_connections + max_pending_handshakes` connection processes for a moment. If that
room is full too, new connections are closed whoever they are from, so a callback must
return quickly. Clients turned away for lack of room get code 4, and rejected ones
code 5.

Rejection happens after the handshake, whose cost it does not save. A flood of
handshakes can still fill `:max_pending_handshakes`. Watch `:refused` and `:retried` in
`Doqx.Listener.stats/1`, which also counts failed handshakes and open connections:

```elixir
{:ok, %{connections: _, failed: _, refused: _}} = Doqx.Listener.stats(MyApp.DoqListener)
```

## Certificate renewal

`Doqx.Listener.reload_certs/1` reads the configured `:certfile` and `:keyfile`
again. New connections use the new certificate, and existing ones continue. If
the files are unreadable, invalid or do not match, it returns an error and the
listener keeps the certificate it has. That makes it safe to call while a
renewal is half finished, and to try again. Call it from your renewal hook or
on a timer:

```elixir
:ok = Doqx.Listener.reload_certs(MyApp.DoqListener)
```

This needs the listener's `:name` or PID.

## Telemetry and privacy

DoQx emits `[:doqx, :connection, :stop]`, `[:doqx, :query, :stop]` and
`[:doqx, :handler, :stop]`. Measurements are `:duration` in native time units,
`:count`, and DNS `:bytes` for transactions. With `Telemetry.Metrics`, use
`unit: {:native, :millisecond}`. Metadata
contains `:role` and `:outcome` (an error kind or `:ok`, or `:rejected` for connections
that `:accept` turned away). Connection stop
measures the client handshake attempt or the server connection lifetime.
Query stop describes admitted work. Handler stop covers callback execution
before response encoding. Telemetry handlers execute synchronously and
should finish promptly.

DoQx metrics omit query names, payloads, certificates, peer addresses and
raw callback terms. The application handler and acceptor can see the peer address.
Crashes in either are logged with the exception type and stack trace, leaving out
the message, exit reason and arguments because they can contain query data or addresses.
Protect private keys and remove temporary certificates and diagnostic packet
captures when finished.

## Measurements

Run these from a checkout of the repository:

```sh
certs=$(mktemp -d)
trap 'rm -rf "$certs"' EXIT
sh examples/certificates.sh "$certs"
mix run bench/loopback.exs "$certs" 150
mix test --only soak
```

The benchmark runs cold handshakes, warm A lookups at concurrency 1, 8 and
32, and a near-limit TXT workload. A positive duration runs two timed
mixed A, AAAA, TXT and NXDOMAIN workloads with 32 submitted requests per
100 ms batch interval, then measures after each drain. Pass zero to run
the short profiles only. Every measured reply is checked against the
synthetic zone. Latency histogram bins round up to 10 microseconds.
Linux RSS includes BEAM, native QUIC allocations and runtime overhead.
The reported peaks are sampled, so transient spikes between samples can be missed.

### Short benchmark results

Linux x86_64 on an Intel Xeon Gold 5118 at 2.30 GHz with 24 online schedulers,
Elixir 1.20.2, OTP 29.0.4 and Quicx 0.1.2. A query was 128 DNS bytes. A padded
A answer was 468 bytes, and the maximum TXT answer occupied the 65,535-byte
bucket. The warm and maximum rows ran for three seconds each. The handshake
rate uses measured handshake time and excludes the close calls.

| Load | Concurrency | Completed | Rate/s | p50 µs | p95 µs | p99 µs | Sampled processes | Mailbox depth | BEAM binary bytes | RSS KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Cold handshake | 1 | 40 | 204.8 | 3,172 | 4,291 | 67,944 | — | — | — | — |
| Warm A | 1 | 2,699 | 899.7 | 960 | 1,620 | 2,680 | 133 | 3 | 474,864 | 134,344 |
| Warm A | 8 | 9,104 | 3,032.6 | 1,750 | 2,520 | 2,920 | 150 | 5 | 399,736 | 134,348 |
| Warm A | 32 | 13,344 | 4,440.6 | 3,710 | 5,760 | 6,530 | 199 | 6 | 422,408 | 131,616 |
| Maximum TXT | 32 | 6,048 | 2,007.3 | 8,980 | 14,650 | 16,410 | 198 | 4 | 1,883,200 | 141,864 |

There were zero timeouts and zero incorrect replies. The benchmark sampled
the whole BEAM process every 20 ms while requests were active. Rates varied
by up to about 40 percent between repeated runs on this shared host.

### Mixed workload

The same run continued with two 150-second mixed workloads.

| Run | Correct replies | Rate/s | p50 µs | p95 µs | p99 µs | Timeouts | Incorrect |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 47,552 | 316.8 | 4,360 | 7,030 | 8,570 | 0 | 0 |
| 2 | 47,552 | 316.8 | 4,650 | 7,870 | 9,440 | 0 | 0 |

| Snapshot | Processes | Max mailbox depth | BEAM binary bytes | RSS KiB |
| --- | ---: | ---: | ---: | ---: |
| Before load | 125 | 0 | 216,656 | 124,528 |
| After first drain | 125 | 0 | 379,720 | 133,136 |
| After second drain | 125 | 0 | 380,304 | 133,548 |
| Listener stopped | 116 | 0 | 365,792 | 133,664 |

The process count returned to baseline after each drain, and memory stayed
level between drains. Two ten-minute runs of an earlier development build with
Quicx 0.1.0 completed 190,112 correct replies each, also with no timeouts or
incorrect replies. Longer runs and wide-area networks have not been measured.
