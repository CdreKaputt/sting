// Package forward implements a [resolver.Resolver] that sends every query to
// one upstream server.
package forward

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/CdreKaputt/sting/internal/resolver"
)

// ErrQuestionMismatch means an upstream reply answered a different question
// from the one asked. Resolve returns it wrapped with details, so check for it
// with [errors.Is].
var ErrQuestionMismatch = errors.New("upstream question mismatch")

// Resolver sends each query to a single upstream server. It queries over UDP
// and retries over TCP when the UDP reply is truncated. It is safe for
// concurrent use.
type Resolver struct {
	client   *dns.Client
	upstream string
}

var _ resolver.Resolver = (*Resolver)(nil)

// New returns a Resolver that sends queries to upstream and gives up on each
// exchange after upstreamTimeout.
func New(upstream netip.AddrPort, upstreamTimeout time.Duration) *Resolver {
	c := dns.NewClient()
	c.Dialer.Timeout = upstreamTimeout
	c.ReadTimeout = upstreamTimeout
	c.WriteTimeout = upstreamTimeout

	return &Resolver{
		client:   c,
		upstream: upstream.String(),
	}
}

// Resolve sends req to the upstream server and returns a [resolver.Result]
// with [resolver.SourceForwarded] as its source, following the
// [resolver.Resolver] rules. The upstream query gets a new random ID and none
// of the client's EDNS options. EDNS options in the reply are removed too.
func (r *Resolver) Resolve(ctx context.Context, req *dns.Msg) (resolver.Result, error) {
	if n := len(req.Question); n != 1 {
		return resolver.Result{}, fmt.Errorf("query has %d questions, want 1", n)
	}

	// Copy is shallow, so q shares Question with req. Replace q's fields, but
	// never edit what they point to.
	q := req.Copy()
	q.ID = dns.ID()
	q.Data = nil   // drop the client's wire bytes so Exchange packs q instead
	q.Pseudo = nil // drop the client's EDNS options

	resp, err := r.exchange(ctx, q, "udp")
	if err != nil {
		return resolver.Result{}, err
	}
	if resp.Truncated {
		// Too big for UDP. Ask again over TCP for the full reply.
		q.ID = dns.ID()
		q.Data = nil // don't repack into a buffer the UDP reply may share
		if resp, err = r.exchange(ctx, q, "tcp"); err != nil {
			return resolver.Result{}, err
		}
	}

	resp.Pseudo = nil // drop the upstream's EDNS options
	resp.ID = req.ID  // the client expects to see its own ID
	return resolver.Result{Reply: resp, Source: resolver.SourceForwarded}, nil
}

// exchange sends q to the upstream server over network ("udp" or "tcp") and
// checks that the reply answers q's question.
func (r *Resolver) exchange(ctx context.Context, q *dns.Msg, network string) (*dns.Msg, error) {
	resp, _, err := r.client.Exchange(ctx, q, network, r.upstream)
	if err != nil {
		return nil, fmt.Errorf("%s exchange: %w", network, err)
	}
	if err := checkQuestion(q.Question[0], resp.Question); err != nil {
		return nil, err
	}
	return resp, nil
}

// checkQuestion checks that got, the question section of an upstream reply,
// holds exactly one question matching want in name, type and class. If it
// doesn't, the error wraps ErrQuestionMismatch.
func checkQuestion(want dns.RR, got []dns.RR) error {
	if len(got) != 1 {
		return fmt.Errorf(
			"%w: asked %s, got %d questions",
			ErrQuestionMismatch,
			describeQuestion(want),
			len(got),
		)
	}
	g := got[0]
	if !dns.EqualName(want.Header().Name, g.Header().Name) ||
		dns.RRToType(want) != dns.RRToType(g) ||
		want.Header().Class != g.Header().Class {
		return fmt.Errorf(
			"%w: asked %s, got %s",
			ErrQuestionMismatch,
			describeQuestion(want),
			describeQuestion(g),
		)
	}
	return nil
}

// describeQuestion formats a question as "name TYPE CLASS" for error messages.
func describeQuestion(rr dns.RR) string {
	h := rr.Header()
	return fmt.Sprintf(
		"%s %s %s",
		h.Name,
		dnsutil.TypeToString(dns.RRToType(rr)),
		dnsutil.ClassToString(h.Class),
	)
}
