// Both network roles use dnsproxy's DoQ stack. The zone lives in memory.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
)

type zone struct{}

func (zone) Address() string { return "fixture.test." }
func (zone) Close() error    { return nil }

func (zone) Exchange(_ context.Context, req *dns.Msg) (*dns.Msg, error) {
	resp := new(dns.Msg).SetReply(req)
	resp.Authoritative = true
	resp.Compress = true
	q := req.Question[0]
	header := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 60}

	switch strings.ToLower(q.Name) {
	case "example.test.":
		switch q.Qtype {
		case dns.TypeA:
			resp.Answer = []dns.RR{&dns.A{Hdr: header, A: net.ParseIP("192.0.2.1")}}
		case dns.TypeAAAA:
			resp.Answer = []dns.RR{&dns.AAAA{Hdr: header, AAAA: net.ParseIP("2001:db8::1")}}
		case dns.TypeTXT:
			resp.Answer = []dns.RR{&dns.TXT{Hdr: header, Txt: largeTXT()}}
		}
	default:
		resp.Rcode = dns.RcodeNameError
	}
	if len(resp.Answer) == 0 {
		soa, err := dns.NewRR("test. 60 IN SOA ns.test. admin.test. 1 60 60 60 60")
		if err != nil {
			return nil, err
		}
		resp.Ns = []dns.RR{soa}
	}
	return resp, nil
}

func largeTXT() []string {
	txt := make([]string, 8)
	for i := range txt {
		txt[i] = strings.Repeat("x", 200)
	}
	return txt
}

func serve(cert, key string) error {
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return err
	}
	ctx := context.Background()
	server, err := proxy.New(&proxy.Config{
		QUICListenAddr: []*net.UDPAddr{{IP: net.IPv4(127, 0, 0, 1)}},
		TLSConfig:      &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13},
		UpstreamConfig: &proxy.UpstreamConfig{Upstreams: []upstream.Upstream{zone{}}},
	})
	if err != nil {
		return err
	}
	if err = server.Start(ctx); err != nil {
		return err
	}
	fmt.Printf("READY %d\n", server.Addr(proxy.ProtoQUIC).(*net.UDPAddr).Port)
	// Closing stdin stops the fixture even if the ExUnit owner exits unexpectedly.
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	return server.Shutdown(ctx)
}

func verify(port, caFile string, edns bool) error {
	ca, err := os.ReadFile(caFile)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return fmt.Errorf("invalid CA")
	}
	alpn := ""
	client, err := upstream.AddressToUpstream("quic://127.0.0.1:"+port, &upstream.Options{
		RootCAs: pool,
		Timeout: 4 * time.Second,
		VerifyConnection: func(state tls.ConnectionState) error {
			if state.NegotiatedProtocol != "doq" {
				return fmt.Errorf("unexpected ALPN %q", state.NegotiatedProtocol)
			}
			alpn = state.NegotiatedProtocol
			return nil
		},
	})
	if err != nil {
		return err
	}
	defer client.Close()
	for _, tc := range []struct {
		name string
		typ  uint16
	}{
		{"example.test.", dns.TypeA},
		{"example.test.", dns.TypeAAAA},
		{"example.test.", dns.TypeTXT},
		{"missing.test.", dns.TypeA},
	} {
		req := new(dns.Msg).SetQuestion(tc.name, tc.typ)
		if edns {
			req.SetEdns0(1232, false)
		}
		resp, err := client.Exchange(context.Background(), req)
		if err != nil {
			return err
		}
		if err = verifyAnswer(resp, tc.name, tc.typ); err != nil {
			return err
		}
		if !edns && resp.IsEdns0() != nil {
			return fmt.Errorf("unsolicited OPT")
		}
		if edns && resp.IsEdns0() == nil {
			return fmt.Errorf("missing OPT")
		}
		fmt.Printf("QUIC ALPN=%s type=%d rcode=%d answers=%d authority=%d bytes=%d\n",
			alpn, tc.typ, resp.Rcode, len(resp.Answer), len(resp.Ns), resp.Len())
	}
	return nil
}

func verifyAnswer(resp *dns.Msg, name string, typ uint16) error {
	if name == "missing.test." {
		if resp.Rcode == dns.RcodeNameError && len(resp.Answer) == 0 && len(resp.Ns) == 1 {
			if soa, ok := resp.Ns[0].(*dns.SOA); ok && soa.Hdr.Name == "test." && soa.Serial == 1 {
				return nil
			}
		}
		return fmt.Errorf("wrong negative response")
	}
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		return fmt.Errorf("wrong answer count or RCODE for type %d", typ)
	}
	switch answer := resp.Answer[0].(type) {
	case *dns.A:
		if typ == dns.TypeA && answer.A.String() == "192.0.2.1" {
			return nil
		}
	case *dns.AAAA:
		if typ == dns.TypeAAAA && answer.AAAA.String() == "2001:db8::1" {
			return nil
		}
	case *dns.TXT:
		if typ == dns.TypeTXT && strings.Join(answer.Txt, "") == strings.Join(largeTXT(), "") && resp.Len() > 1232 {
			return nil
		}
	}
	return fmt.Errorf("wrong answer data for type %d", typ)
}

func main() {
	if len(os.Args) < 4 {
		log.Fatal("usage: peer serve CERT KEY | peer query PORT CA [noedns]")
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2], os.Args[3])
	case "query":
		err = verify(os.Args[2], os.Args[3], len(os.Args) == 4)
	default:
		log.Fatal("unknown mode")
	}
	if err != nil {
		log.Fatal(err)
	}
}
