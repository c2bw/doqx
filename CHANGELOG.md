# Changelog

## 0.1.0 — 2026-12-28

First release.

* Added an authenticated DNS over QUIC client. Concurrent callers share one connection, with deadlines, bounded concurrency and cancellation when a caller exits.
* Added a supervised listener that passes decoded queries to a handler module, with limits on connections and concurrent queries, handler deadlines and graceful shutdown.
* Added a bounded DNS codec with typed A, AAAA, NS, CNAME, SOA, PTR, MX, TXT, SRV and DNAME records, and EDNS(0).
* Added padding: EDNS padding in both roles, and 1,200-byte QUIC packets from the listener.
* Added `:telemetry` events for connections, queries and handlers.
