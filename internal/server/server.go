// Package server serves DNS over UDP and TCP, answering each query with a
// [resolver.Resolver].
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/CdreKaputt/sting/internal/resolver"
)

const (
	// tcpIdleTimeout is how long a TCP connection can wait for a reply. The
	// upstream timeout must stay below it, so that a SERVFAIL for a dead
	// upstream is sent before the connection closes.
	tcpIdleTimeout = 3 * time.Second

	// shutdownTimeout is how long Run waits for the listeners to stop.
	shutdownTimeout = 5 * time.Second
)

// errPack marks a reply that failed to pack. ServeDNS replies SERVFAIL when
// it sees this error. It doesn't for write errors, because that reply would
// fail the same way.
var errPack = errors.New("pack")

// Server answers DNS queries using a resolver. It is safe for concurrent use.
type Server struct {
	listenAddr string
	resolver   resolver.Resolver
	logger     *slog.Logger
}

var _ dns.Handler = (*Server)(nil)

// New returns a Server that will listen on addr, answer queries with res and
// log to logger.
func New(addr netip.AddrPort, res resolver.Resolver, logger *slog.Logger) *Server {
	return &Server{
		listenAddr: addr.String(),
		resolver:   res,
		logger:     logger,
	}
}

// Run starts the UDP and TCP listeners and serves queries until ctx is
// cancelled or a listener fails. Before returning, it shuts down every
// listener that started.
//
// Run returns nil when ctx is cancelled. It returns an error if a listener
// fails to start or stops unexpectedly.
func (s *Server) Run(ctx context.Context) error {
	started := make(chan *dns.Server, 2)
	errs := make(chan error, 2)
	listeners := []*dns.Server{
		s.newListener("udp", started),
		s.newListener("tcp", started),
	}
	for _, l := range listeners {
		go func() {
			if err := l.ListenAndServe(); err != nil {
				errs <- fmt.Errorf("%s listener: %w", l.Net, err)
			}
		}()
	}

	// Each listener reports either started or on errs.
	var running []*dns.Server
	var startErr error
	for range listeners {
		select {
		case l := <-started:
			running = append(running, l)
		case err := <-errs:
			startErr = errors.Join(startErr, err)
		}
	}
	if startErr != nil {
		shutdown(running)
		return startErr
	}
	s.logger.Info("listening", "addr", s.listenAddr)

	// Serve until ctx is cancelled or a listener fails.
	var runErr error
	select {
	case <-ctx.Done():
		s.logger.Info("shutting down")
	case runErr = <-errs:
	}
	shutdown(running)
	return runErr
}

// newListener returns a listener for network that sends itself on started
// once it is ready for queries.
func (s *Server) newListener(network string, started chan<- *dns.Server) *dns.Server {
	l := dns.NewServer()
	l.Addr = s.listenAddr
	l.Net = network
	l.Handler = s
	l.IdleTimeout = tcpIdleTimeout
	l.NotifyStartedFunc = func(context.Context) { started <- l }
	return l
}

// shutdown stops the listeners. They share one shutdownTimeout between them.
func shutdown(listeners []*dns.Server) {
	// Run's ctx may already be cancelled, so start from a fresh context.
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	for _, l := range listeners {
		l.Shutdown(ctx)
	}
}
