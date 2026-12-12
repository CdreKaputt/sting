package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

const (
	listenAddr      = "127.0.0.1:8053"
	upstream        = "1.1.1.1:53"
	upstreamTimeout = 2 * time.Second
)

var errQuestionMismatch = errors.New("upstream question mismatch")

func newUpstreamClient() *dns.Client {
	c := dns.NewClient()
	c.Dialer.Timeout = upstreamTimeout
	c.ReadTimeout = upstreamTimeout
	c.WriteTimeout = upstreamTimeout
	return c
}

func writeRcode(w dns.ResponseWriter, r *dns.Msg, rcode uint16) {
	dnsutil.SetReply(r)
	r.Rcode = rcode
	if err := r.Pack(); err != nil {
		log.Printf("pack error: %v", err)
		return
	}
	if _, err := io.Copy(w, r); err != nil {
		log.Printf("write error: %v", err)
	}
}

func checkQuestion(want dns.RR, got []dns.RR) error {
	if len(got) != 1 {
		return fmt.Errorf("%w: asked %s, got %d questions", errQuestionMismatch, describeQuestion(want), len(got))
	}
	g := got[0]
	if !dns.EqualName(want.Header().Name, g.Header().Name) ||
		dns.RRToType(want) != dns.RRToType(g) ||
		want.Header().Class != g.Header().Class {
		return fmt.Errorf("%w: asked %s, got %s", errQuestionMismatch, describeQuestion(want), describeQuestion(g))
	}
	return nil
}

func describeQuestion(rr dns.RR) string {
	h := rr.Header()
	return fmt.Sprintf("%s %s %s", h.Name, dnsutil.TypeToString(dns.RRToType(rr)), dnsutil.ClassToString(h.Class))
}

func forward(ctx context.Context, client *dns.Client, r *dns.Msg, network string) (*dns.Msg, error) {
	q := r.Copy() // shallow copy: same question, flags, and EDNS size
	q.ID = dns.ID()
	q.Data = nil   // drop the client's wire bytes so Exchange packs our version
	q.Pseudo = nil // clear out any options from the client

	resp, err := exchange(ctx, client, q, network)
	if err != nil {
		return nil, err
	}
	if resp.Truncated {
		// resp truncated; ask again over TCP for all of it.
		q.ID = dns.ID()
		q.Data = nil
		if resp, err = exchange(ctx, client, q, "tcp"); err != nil {
			return nil, err
		}
	}

	resp.Pseudo = nil // clear out any upstream options
	resp.ID = r.ID    // the client expects to see its own ID
	return resp, nil
}

// exchange sends q upstream over network and checks the reply answers q's question.
func exchange(ctx context.Context, client *dns.Client, q *dns.Msg, network string) (*dns.Msg, error) {
	resp, _, err := client.Exchange(ctx, q, network, upstream)
	if err != nil {
		return nil, fmt.Errorf("%s exchange: %w", network, err)
	}
	if err := checkQuestion(q.Question[0], resp.Question); err != nil {
		return nil, err
	}
	return resp, nil
}

// fitUDP truncates resp if it is larger than the client's UDP buffer
// (512 bytes without EDNS). The client sees the TC bit and retries over TCP.
func fitUDP(resp, req *dns.Msg) {
	limit := max(int(req.UDPSize), dns.MinMsgSize)
	if resp.Len() > limit {
		dnsutil.Truncate(resp)
	}
}

func newHandler(client *dns.Client) dns.HandlerFunc {
	return func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
		if err := r.Unpack(); err != nil {
			log.Printf("unpack error: %v", err)
			writeRcode(w, r, dns.RcodeFormatError)
			return
		}

		resp, err := forward(ctx, client, r, w.LocalAddr().Network())
		if err != nil {
			log.Printf("upstream error for %s: %v", r.Question[0].Header().Name, err)
			writeRcode(w, r, dns.RcodeServerFailure)
			return
		}

		if w.LocalAddr().Network() == "udp" {
			fitUDP(resp, r)
		}

		if err := resp.Pack(); err != nil {
			log.Printf("pack upstream response: %v", err)
			writeRcode(w, r, dns.RcodeServerFailure)
			return
		}
		if _, err := io.Copy(w, resp); err != nil {
			log.Printf("write response: %v", err)
		}
	}
}

func newServer(network string, h dns.Handler, started chan<- struct{}) *dns.Server {
	s := dns.NewServer()
	s.Addr = listenAddr
	s.Net = network
	s.Handler = h
	s.NotifyStartedFunc = func(context.Context) { started <- struct{}{} }
	return s
}

func main() {
	handler := newHandler(newUpstreamClient())

	started := make(chan struct{}, 2)
	errs := make(chan error, 2)
	servers := []*dns.Server{
		newServer("udp", handler, started),
		newServer("tcp", handler, started),
	}
	for _, s := range servers {
		go func() {
			if err := s.ListenAndServe(); err != nil {
				errs <- err
			}
		}()
	}

	// wait until both listeners are up, or fail fast if either can't bind
	for range servers {
		select {
		case <-started:
		case err := <-errs:
			log.Fatalf("listener failed to start: %v", err)
		}
	}
	log.Printf("forwarding %s (udp+tcp) -> %s", listenAddr, upstream)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	select {
	case <-ctx.Done():
		log.Printf("shutting down")
	case err := <-errs:
		log.Printf("listener stopped: %v", err)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		s.Shutdown(shutdownCtx)
	}
}
