# Compliance

DoQx implements the single-response profile described here. The base
specifications are [RFC 9250](https://www.rfc-editor.org/rfc/rfc9250.html),
[RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html),
[RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html),
[RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.html),
[RFC 6891](https://www.rfc-editor.org/rfc/rfc6891.html),
[RFC 7830](https://www.rfc-editor.org/rfc/rfc7830.html) and
[RFC 8467](https://www.rfc-editor.org/rfc/rfc8467.html).
[Verified erratum 7883](https://www.rfc-editor.org/errata/eid7883) makes the
padding requirement explicit in §7.5 as well as §5.4.

Test IDs in this guide, such as T05, appear in the names of the tests that cover
each requirement.

## Tested versions

Development used Quicx 0.1.3 with its precompiled x86_64 Linux NIF, Elixir
1.20.2 and OTP 29.0.4. The test suite also passes on Elixir 1.17.3 with OTP
27.3.4.21 and Elixir 1.20.5 with OTP 29.2.1.

## DNS codec

The DNS codec implements a bounded subset. dns_erlang 6.1.0
(Apache-2.0, OTP 27+, with base32) exposes full-consumption results and typed
records. Its generic RDATA fallback and normalization would require a
separate per-type policy for safely relocating names and deciding when malformed
known types could be retained. DoQx keeps that policy inside its codec. For
example, CH A, NSAP-PTR, A6 and all legacy SIG and TSIG records are rejected.
[RFC 3597](https://www.rfc-editor.org/rfc/rfc3597.html) prohibits compression in
new types, permitting opaque data for those types. Its §4 asks receivers to decompress
the names in RP, AFSDB, RT, SIG, PX, NXT, NAPTR and SRV, and those of all types from RFC
1035, which include MD, MF, MB, MG, MR and MINFO. DoQx does so for all of them but SIG,
and also for KX, although RFC 2230 §3 forbids compressing it. None of these
names are compressed when sent. Limits and trailing-dot
normalization are documented in the architecture and operations guides.

## Transport behavior

- **Credit.** DoQx sets `max_uni_streams: 0` in both roles. `max_bidi_streams`
  is zero on clients and `max_in_flight` on listeners. T05 checks that a
  compliant peer's illegal open waits for credit until its own deadline. The
  attempt is blocked locally by the peer and emits no visible event, so the
  connection stays open. The accept path still rejects a wrong-direction
  stream with code 2 if one is ever delivered.
- **Cancellation.** T02/T03 receives a complete query and EOF, has the client
  stop reading, then observes `{:error, {:stopped, 3}}` on the server's
  unwritten response using `wait_delivered/2`. T03 confirms handler work is
  stopped, which the server learns through `notify_stop`. The client turns on
  `notify_stop` before writing. T05 observes a STOP during a partial write and
  after complete delivery of the query, and closes the connection in both
  cases. A STOP that arrives after the complete response is ignored, because
  the transaction has already ended.
- **Cleanup.** The relevant Quicx settings are `max_idle_timeout`, operation
  `timeout`, `handshake_timeout`, `max_pending_handshakes`, listener
  `max_connections`, `exit_code`, and listener shutdown and drain timeouts.
  `stop_sending/2`, `reset/2` and `close/3` carry application codes. Dropping an
  unread receive half can emit STOP automatically. DoQx closes the connection
  on early admission overload and retains unread handles until it closes.
- **Padding.** Quicx supports a fixed outbound size via `padding: 1200`.
  DoQx sets it on the listener transport. The setting is connection-wide and
  covers both EDNS and EDNS-free requests. RFC 7830 §4 forbids EDNS padding in
  a response to an EDNS-free query. I01 checks that the DNS reply contains no
  OPT in that case and uses a loopback UDP relay to verify 1,200-byte server
  datagrams with short headers. Clients continue to pad queries via EDNS.
  See the [Quicx 0.1.3 operations guide](https://github.com/c2bw/quicx/blob/v0.1.3/guides/operations.md#packet-padding).

## Matrix

| RFC section | Requirement | Level | Module | Test ID | Status | Limitations |
| --- | --- | --- | --- | --- | --- | --- |
| 9250 §4.1, §5.1 | Negotiate `doq` and authenticate configured identity | Protocol / strict profile | Client, Listener, Quicx | T01, I01 | Verified | Missing ALPN locally rejected at Quicx options boundary |
| 9250 §4.1.1 | Default UDP 853, custom mutual port, no UDP 53 | MUST | Options | T01 | Verified | Tests use ephemeral or explicit alternate ports |
| 9250 §4.2, §5.5.1 | Reuse a dedicated connection, isolate queries and responses on client bidi streams | MUST / SHOULD | Client, Server.Connection | T02, I01 | Verified | Single-response profile |
| 9250 §4.2, §4.6 | Two-byte length, exact count and FIN, 65,535-byte maximum | MUST | Wire, Transport | W01–W03, T02, T05, P01 | Verified | A smaller payload cap is local policy |
| 9250 §4.2.1 | DNS IDs zero on both paths | MUST | DNS | D04, T05 | Verified | Signed messages are unsupported |
| 9250 §4.3.1 | Client cancellation sends STOP_SENDING; server stops handler work | MUST / SHOULD | Client.Transaction, Server.Transaction | T03 | Verified in tested races | STOP after stream delivery can have no transport effect |
| 9250 §4.3.1 | Server ceases work and resets on peer reset before query FIN | MUST | Server.Transaction | T04 | Verified | Server defers dispatch until request FIN |
| 9250 §4.3.2 | Send DNS errors; reset with code 1 if unable | SHOULD | Server.Transaction | D04, T04 | Verified | Unrecoverable DNS syntax can require reset |
| 9250 §4.3.3 | Early, missing or surplus FIN/data, wrong direction, STOP, keepalive cause connection-level error | SHOULD | Client, Server.Connection, Transport, DNS | T05 | Partial | Observable cases verified, including STOP after query delivery. STOP after the complete response is ignored. Illegal opens are blocked by zero credit, without notification |
| 9250 §4.3.4, §8.4 | Unknown or invalid application code treated as unspecified | MUST | Error, Transport | T04 | Verified for tested stream and connection codes | The reserved code is never generated by DoQx |
| 9250 §4.4 | Negotiate idle timeout; terminate pending work on connection failure | SHOULD / MUST | Client, Quicx | T04, T07 | Verified | Supervised clients replace a lost connection on the next query. A proactive last-packet idle check is deferred |
| 9250 §4.5, §7.1–7.2 | Session resumption and early data | MAY | Options | — | Excluded by profile | Early data disabled in both roles |
| 9250 §5.2 | Fallback and remembering unsupported resolver IPs | MAY / SHOULD | Client | — | Deferred | The API returns failure to the application |
| 9250 §5.3, RFC 9000 §8.1 | Address validation and amplification controls | QUIC | Quicx | T01 | Delegated | Packet-level anti-amplification behavior is outside local verification |
| 9250 §5.4, §7.5; 7830 §4; 8467 §4 | Inject EDNS padding or pad QUIC packets | MUST / policy | DNS.Padding, Options, Quicx | D03, I01 | Verified on loopback | EDNS-free responses are covered by packet padding. Timing and packet count remain observable |
| 9250 §5.5.2 | EDNS TCP Keepalive forbidden | MUST | DNS, DNS.Padding, DNS.Recovery | D03, D06, T05 | Verified | Fatal on either receive path when structurally observable |
| 1035 §4.1; 6891 §6; 9619 §4; 3597 §4 | Syntax, single OPT, name/record encoding, FORMERR and opaque data | MUST / profile | DNS | D01–D06, P01, P02 | Verified for tested subset | Explicit legacy exclusions and no DNSSEC validation. Undecodable responses fail one query without closing the connection |
| 9250 §4.3, §4.4 | Excessive load and administrative shutdown | Local policy | Client, Listener, Acceptor | T06, T07, T09 | Verified for tested scopes | Peers rejected by `:accept` get code 5. Saturation can close an affected connection to avoid server STOP_SENDING |
| 9250 §4.2, Appendix A | Multi-response operations | Excluded | DNS | D04 | Refused by profile | AXFR and IXFR are valid operations outside this profile |
| 9250 §4.1–4.2 | Independent client and server interoperability | Delivery gate | Both roles | I01 | Verified | dnsproxy evidence in the interoperability guide |
