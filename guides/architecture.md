# Architecture

## Client execution

A GenServer owns the Quicx connection. A client from `Doqx.connect/2` monitors
the process that created it, and ends with that process or with its connection.

A `Doqx.Client` child outlives its connections. It connects before `start_link/1`
returns, so an unreachable resolver fails the start. When a connection is lost,
queries in flight fail, and the next query makes the client dial again. Dialing
happens in a linked process, so the client can still be closed meanwhile.
Queries that arrive while it dials share that attempt, up to `max_in_flight`,
and get its error if it fails. The query after that starts a new attempt.
`Doqx.close/1` ends the child normally, and its transient restart policy leaves
it stopped.

Callers serialize DNS in their own processes. The owner admits only a small
request with a reference, reply alias and absolute deadline. An admitted worker
receives the framed payload directly, owns its stream, and waits for FIN. The
owner monitors each worker and caller, removes monitors on completion, and
sends one terminal result through the caller's alias. Workers ask Quicx for a
message when the server stops reading the query, so a STOP_SENDING that arrives
before the complete response is a protocol failure even if the query was
already delivered. A caller entering the wait stage monitors the owner.
Protocol failure closes the connection before releasing waiters. Caller death
signals cancellation to the worker. Opens and delivery checks use short native
waits. Writes use one asynchronous submission. A partially accepted write is
abandoned with STOP_SENDING and RESET_STREAM as appropriate. The worker keeps a
single absolute deadline, with a shorter FIN deadline once an entire body
arrives.

## Listener execution

The listener child owns the Quicx listener and a shared admission process.
A Quicx connection callback owns each accepted connection. It takes one
active stream notification at a time and transfers the passive stream to
a monitored worker after admission. The admission process also monitors
the workers it admits, so a connection exit during handoff frees the
reservation. The connection callback holds no DNS packets in its mailbox.

A stream worker reads a complete frame and FIN, then turns on Quicx's
`notify_stop` and starts a monitored handler. Quicx sends the worker a message
on STOP_SENDING even before the response is written. The worker tears down
the handler on a visible cancellation or on its own handler deadline. A peer
reset before query FIN terminates the transaction without invoking the handler
and resets the send half. Unsafe DNS syntax or signed data can require a reset.
A bounded envelope scan allows FORMERR for recoverable syntax and identifies
signed data and TCP Keepalive even when an earlier typed record failed to
decode.

At admission saturation, DoQx closes the affected connection with code 4.
Releasing an unread stream individually in Quicx can emit STOP_SENDING, which
is fatal for a DoQ client. Clients grant no stream credit. Listeners grant
`max_in_flight` bidirectional streams and no unidirectional ones. The server
still checks that an incoming stream is client-initiated and bidirectional
before doing application work.

On shutdown the native listener halts new accepts. Active connection callbacks
drain the workers already admitted, up to the configured shutdown budget.
The underlying listener closes remaining connections at the deadline. Workers
monitor the connection callback and terminate handler work when the callback
exits. Finished responses are delivered using Quicx's drain operation.

With an acceptor, the connection callback first calls it in its own process, and then
claims a place from a second admission process, which holds the limit of
`max_connections` and monitors the callbacks it admits. Quicx has to count a
connection before anything can reject it, so its own limit is raised by
`max_pending_handshakes`. That keeps peers that are being turned away from filling
the places of accepted ones, and keeps the number of processes bounded.

## Error scope

Protocol violations are connection-scoped and use code 2. DNS response codes
are application results. A client treats a response it cannot decode as a
failure of that query alone. A nonzero ID, EDNS TCP Keepalive or a question
that does not match is still a protocol violation. Handler exceptions, invalid
results and handler timeouts yield SERVFAIL where a valid response can be
encoded. If encoding still fails after the fallback, the response half resets
with code 1. Ordinary stream resets fail only the associated transactions.
Unrecognized or contextually unexpected application codes map to code 5.
Administrative close uses code 0. A server read stalled before a complete DNS
frame may also close with code 0 under the local dangling-stream policy.

The framer retains one split prefix byte and bounded body fragments. It
rejects surplus bytes before DNS decoding and assembles the DNS body once.
The DNS codec caps section entries, validates offsets against previously
decoded label boundaries, and requires complete section and RDATA consumption
for its typed records. It emits uncompressed names. For record types that are
kept as raw data but can contain compressed names, it writes the names out in full, and
rejects a message that would no longer fit in 65,535 bytes. This permits predictable
sizing and prevents moving compression pointers from supported typed records
into newly serialized messages.
