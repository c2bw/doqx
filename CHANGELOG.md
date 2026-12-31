# Changelog

## Unreleased

* Fixed callers that exit while waiting for a reconnection. They kept their place until their deadline, so that other queries could fail with `:overloaded`.
* Decoding a message with many pointers to one long name no longer takes up to a second of CPU time. Each name is now decoded once. What is accepted and the result are unchanged.

## 0.1.3 — 2026-12-30

* Added the listener option `:accept`, a `Doqx.Acceptor` callback that turns peers away by address before any query is read. Rejected peers do not count towards `:max_connections`. Their connections have the telemetry outcome `:rejected`.
* Added `Doqx.Listener.stats/1`, with the handshake and connection counts of a listener.
* `Doqx.DNS.Codec` is now public, for servers and clients that also use other DNS transports. It has `decode/1`, `encode/2` and `check_query/1`, and allows the EDNS TCP keepalive option, which remains an error over DoQ.
* Added support for the older record types whose names may be compressed: MD, MF, MB, MG, MR, MINFO, RP, AFSDB, RT, PX and NXT. Their data is wire-format RDATA with every name written out. Before, one such record made a query fail or a reply SERVFAIL.
* Fixed KX and NAPTR records with a compressed name. The compression pointer was kept in `data`, where it has no meaning. Their data is now checked, so malformed KX and NAPTR records are errors in both directions.

## 0.1.2 — 2026-12-28

* **Changed:** telemetry `:duration` is now in native time units, as is usual for `:telemetry`, instead of whole milliseconds. Convert it with `System.convert_time_unit/3`, or use `unit: {:native, :millisecond}` in `Telemetry.Metrics`.
* **Changed:** error reasons are more precise. TLS errors carry the detail from Quicx, such as `:unknown_ca` or `:key_mismatch`, instead of `:authentication_or_configuration`. An unknown resolver name gives `:host_lookup_failed`, and a failed bind the system's reason, such as `:eaddrinuse`, instead of `:quic_failure`.
* `:invalid_options` errors name the option in the new `:option` field and in the message.
* Added `Doqx.Listener.reload_certs/1`, which puts a renewed certificate into use without a restart.

## 0.1.1 — 2026-12-28

* Supervised clients (`Doqx.Client`) reconnect on the next query after losing their connection. Before, an idle timeout stopped them for good.
* Added `:keep_alive_interval` to clients, which holds an idle connection open.
* A response that cannot be decoded fails only its own query, with an `:unsupported` error. Before, it closed the connection and failed every query on it.
* Names may contain any byte. Dots and backslashes inside a label are written `\.` and `\\`, and bytes that are not printable ASCII as `\DDD`. Handlers can now receive such names.
* Compressed SRV targets are accepted, and the reserved header bit is ignored.
* A handler reply with EDNS data no longer becomes SERVFAIL when the query had none. The EDNS data is dropped.
* Handler crashes and invalid return values are logged, without messages or arguments that could contain query data.
* Unexpected messages no longer stop the listener.
* Requires Quicx 0.1.3, which fixes a listener crash at `:max_connections` and connects faster to resolvers that are only reachable over IPv6.

## 0.1.0 — 2026-12-28

First release.

* Added an authenticated DNS over QUIC client. Concurrent callers share one connection, with deadlines, bounded concurrency and cancellation when a caller exits.
* Added a supervised listener that passes decoded queries to a handler module, with limits on connections and concurrent queries, handler deadlines and graceful shutdown.
* Added a bounded DNS codec with typed A, AAAA, NS, CNAME, SOA, PTR, MX, TXT, SRV and DNAME records, and EDNS(0).
* Added padding: EDNS padding in both roles, and 1,200-byte QUIC packets from the listener.
* Added `:telemetry` events for connections, queries and handlers.
