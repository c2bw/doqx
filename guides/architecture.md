# Architecture

## Client execution

A GenServer owns the Quicx connection. A standalone client monitors the process
that called `Doqx.connect/2`. A `Doqx.Client` child has a transient restart
policy. Abnormal owner exits can restart the child and establish a new
connection. Normal network closure and administrative close terminate the
child normally. To connect again after a normal exit, explicitly restart the
child or start a new one. Use a registered name, the supervisor's child list,
or a provided child ID to find the current process. In-flight queries terminate
with the old connection.

Callers serialize DNS in their own processes. The owner admits only a small
request with a reference, reply alias and absolute deadline. An admitted worker
receives the framed payload directly, owns its stream, and waits for FIN.
The owner monitors each worker and caller, removes monitors on completion,
and sends one terminal result through the caller's alias. Workers ask Quicx for
a message when the server stops reading the query, so a STOP_SENDING that
arrives before the complete response is a protocol failure even if the query
was already delivered. A caller entering
the wait stage monitors the owner. Protocol failure closes the connection
before releasing waiters. Caller death signals cancellation to the worker.
Opens and delivery checks use short native waits. Writes use one asynchronous
submission. A partially accepted write is abandoned with STOP_SENDING and
RESET_STREAM as appropriate. The worker keeps a single absolute deadline,
with a shorter FIN deadline once an entire body arrives.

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

## Error scope

Protocol violations are connection-scoped and use code 2. DNS response codes
are application results. Handler exceptions, invalid results and handler
timeouts yield SERVFAIL where a valid response can be encoded. If encoding
still fails after the fallback, the response half resets with code 1. Ordinary
stream resets fail only the associated transactions. Unrecognized or
contextually unexpected application codes map to code 5. Administrative close
uses code 0. A server read stalled before a complete DNS frame may also close
with code 0 under the local dangling-stream policy.

The framer retains one split prefix byte and bounded body fragments. It
rejects surplus bytes before DNS decoding and assembles the DNS body once.
The DNS codec caps section entries, validates offsets against previously
decoded label boundaries, and requires complete section and RDATA consumption
for its typed records. It emits uncompressed names. This permits predictable
sizing and prevents moving compression pointers from supported typed records
into newly serialized messages.
