# Interoperability

Test I01 runs both DoQx roles against an independent implementation. It uses AdGuard dnsproxy v0.87.1, quic-go v0.65.0 and miekg/dns v1.1.73.
The independent fixture is built with Go 1.27.5. Both transport roles call
dnsproxy's existing DoQ implementation. A deterministic in-memory test zone
backs its listener. Neither side uses an external DNS upstream.

```sh
mix deps.get
mkdir -p tmp
(cd test/interop/peer && go build -mod=readonly -o ../../../tmp/doqx-interop .)
mix test --only interop
```

The Go executable has `serve CERT KEY` and `query PORT CA [noedns]` modes.
The test requires the binary explicitly. Go may need to download the pinned
toolchain and modules for the first build. Certificate generation uses OpenSSL,
creates a temporary local CA, and signs a leaf with `localhost` and
`127.0.0.1` SANs. ExUnit deletes the files on exit. To generate the same fixture
outside ExUnit, run `sh examples/certificates.sh "$certs"` with an empty
private directory and remove that directory when finished.

## Observed results

Both tests passed locally on Linux x86_64 with Elixir 1.20.2, OTP 29.0.4 and
Quicx 0.1.2.

| DoQ client | DoQ server | Evidence |
| --- | --- | --- |
| DoQx | dnsproxy | Tested A `192.0.2.1`, AAAA `2001:db8::1`, NXDOMAIN with SOA, NODATA with SOA, and eight 200-byte TXT strings |
| dnsproxy | DoQx | Tested matching A and AAAA, NXDOMAIN with the expected SOA, and a TXT response above 1,232 bytes in both EDNS and EDNS-free modes |

The DoQx client offered only `doq`, trusted the temporary CA and authenticated
`localhost` while dialing the loopback IP. The dnsproxy client used
`quic://127.0.0.1:<port>`, verified the IP SAN against the temporary CA, and
asserted the TLS connection state's ALPN. Both endpoints in the fixture
exposed a UDP QUIC listener exclusively.

The independent client measured 468 bytes for A, AAAA and NXDOMAIN with EDNS,
and 1,872 bytes for the padded TXT response. Without EDNS, the corresponding
DNS sizes were 58, 70, 87 and 1,662 bytes, and there was no OPT record. In that
exchange a UDP relay measured nine server datagrams with QUIC short headers.
Every measured UDP payload was 1,200 bytes. The relay forwards the bytes
unchanged and records only sizes. The test asserts the payload size and
allows the datagram count to vary with packetization.
