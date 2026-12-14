package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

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

func (s *Server) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
	if err := r.Unpack(); err != nil {
		log.Printf("unpack error: %v", err)
		writeRcode(w, r, dns.RcodeFormatError)
		return
	}

	resp, err := s.resolver.Resolve(ctx, r)
	if err != nil {
		log.Printf("resolve %s: %v", r.Question[0].Header().Name, err)
		writeRcode(w, r, dns.RcodeServerFailure)
		return
	}

	if w.LocalAddr().Network() == "udp" {
		fitUDP(resp, r)
	}

	if err := send(w, resp); err != nil {
		log.Printf("send response: %v", err)
		if errors.Is(err, errPack) {
			writeRcode(w, r, dns.RcodeServerFailure)
		}
	}
}

func writeRcode(w dns.ResponseWriter, r *dns.Msg, rcode uint16) {
	dnsutil.SetReply(r)
	r.Rcode = rcode
	if err := send(w, r); err != nil {
		log.Printf("write rcode: %v", err)
	}
}

func send(w dns.ResponseWriter, m *dns.Msg) error {
	if err := m.Pack(); err != nil {
		return fmt.Errorf("%w: %w", errPack, err)
	}
	if _, err := io.Copy(w, m); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}

// fitUDP truncates resp if it is larger than the client's UDP buffer
// (512 bytes without EDNS). The client sees the TC bit and retries over TCP.
func fitUDP(resp, req *dns.Msg) {
	limit := max(int(req.UDPSize), dns.MinMsgSize)
	if resp.Len() > limit {
		dnsutil.Truncate(resp)
	}
}
