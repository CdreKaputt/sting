package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// ServeDNS answers a single query. It implements [dns.Handler].
//
// A malformed query gets FORMERR, and a query the resolver can't answer gets
// SERVFAIL. Replies to UDP clients are truncated to the size the client
// advertised.
func (s *Server) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
	if err := r.Unpack(); err != nil {
		log.Printf("unpack error: %v", err)
		writeRcode(w, r, dns.RcodeFormatError)
		return
	}

	// The listener's default accept function guarantees exactly one question.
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

// writeRcode turns r into an empty reply with the given rcode and sends it.
func writeRcode(w dns.ResponseWriter, r *dns.Msg, rcode uint16) {
	dnsutil.SetReply(r)
	r.Rcode = rcode
	if err := send(w, r); err != nil {
		log.Printf("write rcode: %v", err)
	}
}

// send packs m and writes it to w. Pack errors wrap errPack.
func send(w dns.ResponseWriter, m *dns.Msg) error {
	if err := m.Pack(); err != nil {
		return fmt.Errorf("%w: %w", errPack, err)
	}
	if _, err := io.Copy(w, m); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}

// fitUDP truncates resp if it is larger than the UDP size req advertised, or
// 512 bytes if req has no EDNS. The client sees the TC bit and retries over TCP.
func fitUDP(resp, req *dns.Msg) {
	limit := max(int(req.UDPSize), dns.MinMsgSize)
	if resp.Len() > limit {
		dnsutil.Truncate(resp)
	}
}
