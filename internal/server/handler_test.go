package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnstest"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/CdreKaputt/sting/internal/resolver"
)

// resolverFunc adapts a function to resolver.Resolver, the way
// dns.HandlerFunc adapts one to dns.Handler.
type resolverFunc func(ctx context.Context, req *dns.Msg) (resolver.Result, error)

func (f resolverFunc) Resolve(ctx context.Context, req *dns.Msg) (resolver.Result, error) {
	return f(ctx, req)
}

// answerWith returns a resolver that replies to every query with n A records.
func answerWith(n int) resolverFunc {
	return func(ctx context.Context, req *dns.Msg) (resolver.Result, error) {
		resp := req.Copy()
		resp.Data = nil
		dnsutil.SetReply(resp)
		for i := range n {
			resp.Answer = append(
				resp.Answer,
				dnstest.New(fmt.Sprintf(
					"%s 60 IN A 192.0.2.%d", req.Question[0].Header().Name, i%250+1)),
			)
		}
		return resolver.Result{Reply: resp, Source: resolver.SourceForwarded}, nil
	}
}

// blockAll returns a resolver that answers every query with NXDOMAIN and
// SourceBlocked, the way block.Resolver answers a listed name.
func blockAll() resolverFunc {
	return func(ctx context.Context, req *dns.Msg) (resolver.Result, error) {
		resp := &dns.Msg{MsgHeader: req.MsgHeader, Question: req.Question}
		dnsutil.SetReply(resp)
		resp.Rcode = dns.RcodeNameError
		return resolver.Result{Reply: resp, Source: resolver.SourceBlocked}, nil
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
		t.Errorf(
			"reply ID=%d rcode=%d answers=%d, want 4242, NOERROR, 1",
			reply.ID,
			reply.Rcode,
			len(reply.Answer),
		)
	}
}

func TestServeDNSSendsBlockedReply(t *testing.T) {
	reply := serve(t, newTestServer(blockAll()), wireQuery(t, "ads.example.com.", 0), false)
	if reply.ID != 4242 || reply.Rcode != dns.RcodeNameError {
		t.Errorf("reply ID=%d rcode=%s, want 4242, NXDOMAIN", reply.ID, dnsutil.RcodeToString(reply.Rcode))
	}
}

func TestServeDNSLogsSource(t *testing.T) {
	tests := []struct {
		name string
		res  resolverFunc
		want string
	}{
		{"forwarded", answerWith(1), "source=forwarded"},
		{"blocked", blockAll(), "source=blocked"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs strings.Builder
			logger := slog.New(
				slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			s := New(netip.MustParseAddrPort("127.0.0.1:8053"), tt.res, logger)

			serve(t, s, wireQuery(t, "example.com.", 0), false)
			if !strings.Contains(logs.String(), tt.want) {
				t.Errorf("logs = %q, want them to contain %q", logs.String(), tt.want)
			}
		})
	}
}
