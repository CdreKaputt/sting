package forward

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnstest"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/CdreKaputt/sting/internal/resolver"
)

// question builds a question RR the same way a real query carries one.
func question(name string, qtype, class uint16) dns.RR {
	return dns.NewMsg(name, qtype, class).Question[0]
}

func TestCheckQuestion(t *testing.T) {
	want := question("example.com", dns.TypeA, dns.ClassINET)

	tests := []struct {
		name  string
		got   []dns.RR
		match bool
	}{
		{"identical", []dns.RR{question("example.com.", dns.TypeA, dns.ClassINET)}, true},
		{"different case", []dns.RR{question("EXAMPLE.com.", dns.TypeA, dns.ClassINET)}, true},
		{"different name", []dns.RR{question("example.org.", dns.TypeA, dns.ClassINET)}, false},
		{
			"name with same suffix",
			[]dns.RR{question("notexample.com.", dns.TypeA, dns.ClassINET)},
			false,
		},
		{"different type", []dns.RR{question("example.com.", dns.TypeAAAA, dns.ClassINET)}, false},
		{"different class", []dns.RR{question("example.com.", dns.TypeA, dns.ClassCHAOS)}, false},
		{"no question", nil, false},
		{"two questions", []dns.RR{want, want}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkQuestion(want, tt.got)
			if tt.match {
				if err != nil {
					t.Errorf("checkQuestion() = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, ErrQuestionMismatch) {
				t.Errorf("checkQuestion() = %v, want ErrQuestionMismatch", err)
			}
		})
	}
}

// upstream starts a fake upstream resolver that answers with handle over both
// UDP and TCP on one local port. Both listeners stop when the test ends.
func upstream(t *testing.T, handle dns.HandlerFunc) netip.AddrPort {
	t.Helper()
	setHandler := func(s *dns.Server) { s.Handler = handle }

	stopUDP, addr, err := dnstest.UDPServer("127.0.0.1:0", setHandler)
	if err != nil {
		t.Fatalf("start fake UDP upstream: %v", err)
	}
	t.Cleanup(stopUDP)

	stopTCP, _, err := dnstest.TCPServer(addr, setHandler)
	if err != nil {
		t.Fatalf("start fake UDP upstream on %s: %v", addr, err)
	}
	t.Cleanup(stopTCP)

	return netip.MustParseAddrPort(addr)
}

// answerA replies to any query with one A record for its name.
func answerA(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
	r.Unpack()
	dnsutil.SetReply(r)
	r.Answer = append(r.Answer, dnstest.New(r.Question[0].Header().Name+" 60 IN A 192.0.2.10"))
	io.Copy(w, r)
}

// query returns a query for name with a fixed, recognizable ID.
func query(name string, qtype uint16) *dns.Msg {
	m := dns.NewMsg(name, qtype)
	m.ID = 4242
	return m
}

func TestForwarderResolve(t *testing.T) {
	fwd := New(upstream(t, answerA), time.Second)
	req := query("example.com.", dns.TypeA)

	res, err := fwd.Resolve(context.Background(), req)
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if res.Source != resolver.SourceForwarded {
		t.Errorf("Source = %v, want %v", res.Source, resolver.SourceForwarded)
	}
	reply := res.Reply

	if reply.ID != req.ID {
		t.Errorf("reply ID = %d, want the client's ID %d", reply.ID, req.ID)
	}
	if len(reply.Answer) != 1 {
		t.Fatalf("reply has %d answers, want 1", len(reply.Answer))
	}
	if req.Response || len(req.Answer) != 0 {
		t.Errorf("Resolve modified the request: %v", req)
	}
}

func TestForwarderRejectsBadQuestionCount(t *testing.T) {
	fwd := New(upstream(t, answerA), time.Second)

	tests := []struct {
		name string
		req  *dns.Msg
	}{
		{"no question", new(dns.Msg)},
		{"two questions", func() *dns.Msg {
			m := query("example.com.", dns.TypeA)
			m.Question = append(m.Question, question("example.org.", dns.TypeA, dns.ClassINET))
			return m
		}()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := fwd.Resolve(context.Background(), tt.req); err == nil {
				t.Errorf(
					"Resolve() succeeded with %d questions, want an error", len(tt.req.Question))
			}
		})
	}
}

func TestForwarderStripsEDNSOptions(t *testing.T) {
	var sawOptions atomic.Int64 // written by the fake upstream's goroutine
	fwd := New(upstream(t, func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
		r.Unpack()
		sawOptions.Store(int64(len(r.Pseudo)))
		dnsutil.SetReply(r)
		r.Pseudo = append(r.Pseudo, &dns.NSID{Nsid: "0a0b0c0d"})
		io.Copy(w, r)
	}), time.Second)

	req := query("example.com.", dns.TypeA)
	req.UDPSize = 1232
	req.Pseudo = append(req.Pseudo, &dns.COOKIE{Cookie: "0102030405060708"})

	res, err := fwd.Resolve(context.Background(), req)
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	reply := res.Reply

	if n := sawOptions.Load(); n != 0 {
		t.Errorf("upstream received %d EDNS options, want 0", n)
	}
	if len(reply.Pseudo) != 0 {
		t.Errorf("reply carries %d EDNS options, want 0", len(reply.Pseudo))
	}
	if len(req.Pseudo) != 1 {
		t.Errorf("request lost its own options: %v", req.Pseudo)
	}
}

func TestForwarderRejectsMismatchedQuestion(t *testing.T) {
	fwd := New(upstream(t, func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
		r.Unpack()
		dnsutil.SetReply(r)
		r.Question[0].Header().Name = "evil.example."
		io.Copy(w, r)
	}), time.Second)

	_, err := fwd.Resolve(context.Background(), query("example.com.", dns.TypeA))
	if !errors.Is(err, ErrQuestionMismatch) {
		t.Fatalf("Resolve() error = %v, want ErrQuestionMismatch", err)
	}
}

func TestForwarderRetriesTruncatedOverTCP(t *testing.T) {
	fwd := New(upstream(t, func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
		if w.LocalAddr().Network() == "udp" {
			r.Unpack()
			dnsutil.SetReply(r)
			r.Truncated = true
			io.Copy(w, r)
			return
		}
		answerA(ctx, w, r)
	}), time.Second)

	res, err := fwd.Resolve(context.Background(), query("example.com.", dns.TypeA))
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	reply := res.Reply

	if reply.Truncated || len(reply.Answer) != 1 {
		t.Errorf(
			"reply truncated=%v with %d answers, want the full TCP answer",
			reply.Truncated,
			len(reply.Answer),
		)
	}
}

func TestForwarderTimesOut(t *testing.T) {
	silent := func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {} // never replies
	fwd := New(upstream(t, silent), 200*time.Millisecond)

	start := time.Now()
	_, err := fwd.Resolve(context.Background(), query("example.com.", dns.TypeA))
	if err == nil {
		t.Fatal("Resolve() succeeded against a silent upstream")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("Resolve() took %s, want about the 200ms timeout", elapsed)
	}
}

func TestForwarderTCPRetryFails(t *testing.T) {
	// A UDP-only upstream that always truncates, so the TCP retry has nowhere
	// to go.
	stop, addr, err := dnstest.UDPServer("127.0.0.1:0", func(s *dns.Server) {
		s.Handler = dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
			r.Unpack()
			dnsutil.SetReply(r)
			r.Truncated = true
			io.Copy(w, r)
		})
	})
	if err != nil {
		t.Fatalf("start fake UDP upstream: %v", err)
	}
	t.Cleanup(stop)
	fwd := New(netip.MustParseAddrPort(addr), time.Second)

	res, err := fwd.Resolve(context.Background(), query("example.com.", dns.TypeA))
	if err == nil {
		t.Fatalf("Resolve() = %v, want an error when the TCP retry fails", res.Reply)
	}
}
