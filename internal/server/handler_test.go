package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnstest"
	"codeberg.org/miekg/dns/dnsutil"
)

// resolverFunc adapts a function to resolver.Resolver, the way
// dns.HandlerFunc adapts one to dns.Handler.
type resolverFunc func(ctx context.Context, req *dns.Msg) (*dns.Msg, error)

func (f resolverFunc) Resolve(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	return f(ctx, req)
}

// answerWith returns a resolver that replies to every query with n A records.
func answerWith(n int) resolverFunc {
	return func(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
		resp := req.Copy()
		resp.Data = nil
		dnsutil.SetReply(resp)
		for i := range n {
			resp.Answer = append(resp.Answer, dnstest.New(fmt.Sprintf("%s 60 IN A 192.0.2.%d", req.Question[0].Header().Name, i%250+1)))
		}
		return resp, nil
	}
}

func newTestServer(res resolverFunc) *Server {
	return New(netip.MustParseAddrPort("127.0.0.1:8053"), res, slog.New(slog.DiscardHandler))
}

// wireQuery returns a query as wire
// bytes in Data, not yet fully unpacked.
func wireQuery(t *testing.T, name string, udpSize uint16) *dns.Msg {
	t.Helper()
	m := dns.NewMsg(name, dns.TypeA)
	m.ID = 4242
	m.UDPSize = udpSize
	if err := m.Pack(); err != nil {
		t.Fatalf("pack query: %v", err)
	}
	return &dns.Msg{Data: append([]byte(nil), m.Data...)}
}

func serve(t *testing.T, s *Server, req *dns.Msg, tcp bool) *dns.Msg {
	t.Helper()
	rec := dnstest.NewRecorder(&dnstest.ResponseWriter{TCP: tcp})
	s.ServeDNS(context.Background(), rec, req)
	if rec.Msg == nil {
		t.Fatalf("ServeDNS wrote no reply")
	}
	if err := rec.Msg.Unpack(); err != nil {
		t.Fatalf("unpack reply: %v", err)
	}
	return rec.Msg
}

func TestServeDNSAnswers(t *testing.T) {
	reply := serve(t, newTestServer(answerWith(1)), wireQuery(t, "example.com.", 0), false)
	if reply.ID != 4242 || reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 1 {
		t.Errorf("reply ID=%d rcode=%d answers=%d, want 4242, NOERROR, 1", reply.ID, reply.Rcode, len(reply.Answer))
	}
}
