package main

import (
	"context"
	"io"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/CdreKaputt/sting/internal/resolver"
)

const (
	listenAddr      = "127.0.0.1:8053"
	upstream        = "1.1.1.1:53"
	upstreamTimeout = 2 * time.Second
)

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

// fitUDP truncates resp if it is larger than the client's UDP buffer
// (512 bytes without EDNS). The client sees the TC bit and retries over TCP.
func fitUDP(resp, req *dns.Msg) {
	limit := max(int(req.UDPSize), dns.MinMsgSize)
	if resp.Len() > limit {
		dnsutil.Truncate(resp)
	}
}

func newHandler(res resolver.Resolver) dns.HandlerFunc {
	return func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
		if err := r.Unpack(); err != nil {
			log.Printf("unpack error: %v", err)
			writeRcode(w, r, dns.RcodeFormatError)
			return
		}

		resp, err := res.Resolve(ctx, r)
		if err != nil {
			log.Printf("resolve %s: %v", r.Question[0].Header().Name, err)
			writeRcode(w, r, dns.RcodeServerFailure)
			return
		}

		if w.LocalAddr().Network() == "udp" {
			fitUDP(resp, r)
		}

		if err := resp.Pack(); err != nil {
			log.Printf("pack response: %v", err)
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
	handler := newHandler(resolver.NewForwarder(netip.MustParseAddrPort(upstream), upstreamTimeout))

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
