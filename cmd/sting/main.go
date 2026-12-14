package main

import (
	"context"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/CdreKaputt/sting/internal/resolver"
	"github.com/CdreKaputt/sting/internal/server"
)

const (
	listenAddr      = "127.0.0.1:8053"
	upstream        = "1.1.1.1:53"
	upstreamTimeout = 2 * time.Second
)

func newServer(network string, h dns.Handler, started chan<- struct{}) *dns.Server {
	s := dns.NewServer()
	s.Addr = listenAddr
	s.Net = network
	s.Handler = h
	s.NotifyStartedFunc = func(context.Context) { started <- struct{}{} }
	return s
}

func main() {
	res := resolver.NewForwarder(netip.MustParseAddrPort(upstream), upstreamTimeout)
	srv := server.New(netip.MustParseAddrPort(listenAddr), res)

	started := make(chan struct{}, 2)
	errs := make(chan error, 2)
	servers := []*dns.Server{
		newServer("udp", srv, started),
		newServer("tcp", srv, started),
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
