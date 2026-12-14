// Package server serves DNS over UDP and TCP, answering each query with a
// [resolver.Resolver].
package server

import (
	"errors"
	"net/netip"

	"codeberg.org/miekg/dns"

	"github.com/CdreKaputt/sting/internal/resolver"
)

// errPack marks a reply that failed to pack. ServeDNS replies SERVFAIL when
// it sees this error. It doesn't for write errors, because that reply would
// fail the same way.
var errPack = errors.New("pack")

// Server answers DNS queries using a resolver. It is safe for concurrent use.
type Server struct {
	listenAddr string
	resolver   resolver.Resolver
}

var _ dns.Handler = (*Server)(nil)

// New returns a Server that will listen on addr and answer queries with res.
func New(addr netip.AddrPort, res resolver.Resolver) *Server {
	return &Server{
		listenAddr: addr.String(),
		resolver:   res,
	}
}
