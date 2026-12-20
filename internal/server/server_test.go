package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/CdreKaputt/sting/internal/resolver"
)

// freePort returns a local address that was recently free
func freePort(t *testing.T) netip.AddrPort {
	t.Helper()
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return netip.MustParseAddrPort(l.LocalAddr().String())
}

func TestRunServersUntilCancelled(t *testing.T) {
	addr := freePort(t)
	s := New(addr, answerWith(1), slog.New(slog.DiscardHandler))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()

	client := dns.NewClient()
	for _, network := range []string{"udp", "tcp"} {
		var reply *dns.Msg
		var err error
		for range 20 {
			reply, _, err = client.Exchange(
				context.Background(), dns.NewMsg("example.com.", dns.TypeA),
				network, addr.String())
			if err == nil {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if err != nil {
			t.Fatalf("%s query: %v", network, err)
		}
		if len(reply.Answer) != 1 {
			t.Errorf("%s reply has %d answers, want 1", network, len(reply.Answer))
		}
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run() after cancel = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run() did not return after cancel")
	}
}

func TestRunFailsWhenPortTaken(t *testing.T) {
	// Hold the UDP port only so the TCP listener starts and must be shut down.
	taken, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	addr := netip.MustParseAddrPort(taken.LocalAddr().String())

	s := New(addr, answerWith(1), slog.New(slog.DiscardHandler))
	done := make(chan error, 1)
	go func() { done <- s.Run(context.Background()) }()

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "udp listener") {
			t.Errorf("Run() = %v, want a udp listener error", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run() did not return when the port was taken")
	}

	// Run shut the TCP listener down, so its port is free again.
	l, err := net.Listen("tcp", addr.String())
	if err != nil {
		t.Fatalf("TCP port still in use after Run returned: %v", err)
	}
	l.Close()
}

func TestServerDNSResolverErrorIsServfail(t *testing.T) {
	failing := resolverFunc(func(context.Context, *dns.Msg) (resolver.Result, error) {
		return resolver.Result{}, errors.New("upstream unreachable")
	})
	reply := serve(t, newTestServer(failing), wireQuery(t, "example.com.", 0), false)
	if reply.Rcode != dns.RcodeServerFailure {
		t.Errorf("rcode = %s, want SERVFAIL", dnsutil.RcodeToString(reply.Rcode))
	}
	if reply.ID != 4242 || len(reply.Question) != 1 {
		t.Errorf(
			"SERVFAIL reply ID=%d questions=%d, want the client's ID and questions",
			reply.ID,
			len(reply.Question),
		)
	}
}

func TestServeDNSMalformedIsFormerr(t *testing.T) {
	req := wireQuery(t, "example.com.", 0)
	req.Data[7] = 1 // claim one answer record that isn't there
	reply := serve(t, newTestServer(answerWith(1)), req, false)
	if reply.Rcode != dns.RcodeFormatError {
		t.Errorf("rcode = %s, want FORMERR", dnsutil.RcodeToString(reply.Rcode))
	}
}

func TestServeDNSFitsUDP(t *testing.T) {
	tests := []struct {
		name          string
		answers       int
		udpSize       uint16
		tcp           bool
		wantTruncated bool
	}{
		{"small answer over UDP", 1, 0, false, false},
		{"large answer, no EDNS", 60, 0, false, true},
		{"large answer, EDNS 4096", 60, 4096, false, false},
		{"large answer over TCP", 60, 0, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reply := serve(
				t,
				newTestServer(answerWith(tt.answers)),
				wireQuery(t, "example.com.", tt.udpSize),
				tt.tcp,
			)
			if reply.Truncated != tt.wantTruncated {
				t.Errorf("truncated = %v, want %v", reply.Truncated, tt.wantTruncated)
			}
			if tt.wantTruncated && len(reply.Answer) != 0 {
				t.Errorf("truncated reply still has %d answers", len(reply.Answer))
			}
			if !tt.wantTruncated && len(reply.Answer) != tt.answers {
				t.Errorf("reply has %d answers, want %d", len(reply.Answer), tt.answers)
			}
		})
	}
}
