package server

import (
	"errors"
	"net/netip"

	"codeberg.org/miekg/dns"

	"github.com/CdreKaputt/sting/internal/resolver"
)

var errPack = errors.New("pack")

type Server struct {
	listenAddr string
	resolver   resolver.Resolver
}

var _ dns.Handler = (*Server)(nil)

func New(addr netip.AddrPort, res resolver.Resolver) *Server {
	return &Server{
		listenAddr: addr.String(),
		resolver:   res,
	}
}
