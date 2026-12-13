package resolver

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// ErrQuestionMismatch means an upstream reply answered a different question
// from the one asked. It is wrapped with details; check for it with errors.Is.
var ErrQuestionMismatch = errors.New("upstream question mismatch")

// Forwarder resolves queries by forwarding them to a single upstream resolver.
// It queries over UDP and retries over TCP when the UDP reply is truncated.
type Forwarder struct {
	client   *dns.Client
	upstream string
}

var _ Resolver = (*Forwarder)(nil)

// NewForwarder returns a Forwarder that sends queries to upstream and gives up
// on each exchange after upstreamTimeout.
func NewForwarder(upstream netip.AddrPort, upstreamTimeout time.Duration) *Forwarder {
	c := dns.NewClient()
	c.Dialer.Timeout = upstreamTimeout
	c.ReadTimeout = upstreamTimeout
	c.WriteTimeout = upstreamTimeout

	return &Forwarder{
		client:   c,
		upstream: upstream.String(),
	}
}

// Resolve forwards req upstream and returns the reply. The upstream query uses
// a fresh random ID and carries no EDNS options from the client; the reply's
// options are stripped too. See [Resolver].
func (f *Forwarder) Resolve(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	if n := len(req.Question); n != 1 {
		return nil, fmt.Errorf("query has %d questions, want 1", n)
	}

	q := req.Copy() // shallow copy: same question, flags, and EDNS size
	q.ID = dns.ID()
	q.Data = nil   // drop the client's wire bytes so Exchange packs our version
	q.Pseudo = nil // clear out any options from the client

	resp, err := f.exchange(ctx, q, "udp")
	if err != nil {
		return nil, err
	}
	if resp.Truncated {
		// resp truncated; ask again over TCP for all of it.
		q.ID = dns.ID()
		q.Data = nil
		if resp, err = f.exchange(ctx, q, "tcp"); err != nil {
			return nil, err
		}
	}

	resp.Pseudo = nil // clear out any upstream options
	resp.ID = req.ID  // the client expects to see its own ID
	return resp, nil
}

// exchange sends q upstream over network and checks the reply answers q's question.
func (f *Forwarder) exchange(ctx context.Context, q *dns.Msg, network string) (*dns.Msg, error) {
	resp, _, err := f.client.Exchange(ctx, q, network, f.upstream)
	if err != nil {
		return nil, fmt.Errorf("%s exchange: %w", network, err)
	}
	if err := checkQuestion(q.Question[0], resp.Question); err != nil {
		return nil, err
	}
	return resp, nil
}

// checkQuestion reports whether got, the question section of an upstream reply,
// holds exactly one question matching want in name, type and class.
func checkQuestion(want dns.RR, got []dns.RR) error {
	if len(got) != 1 {
		return fmt.Errorf("%w: asked %s, got %d questions", ErrQuestionMismatch, describeQuestion(want), len(got))
	}
	g := got[0]
	if !dns.EqualName(want.Header().Name, g.Header().Name) ||
		dns.RRToType(want) != dns.RRToType(g) ||
		want.Header().Class != g.Header().Class {
		return fmt.Errorf("%w: asked %s, got %s", ErrQuestionMismatch, describeQuestion(want), describeQuestion(g))
	}
	return nil
}

// describeQuestion formats a question as "name TYPE CLASS" for error messages.
func describeQuestion(rr dns.RR) string {
	h := rr.Header()
	return fmt.Sprintf("%s %s %s", h.Name, dnsutil.TypeToString(dns.RRToType(rr)), dnsutil.ClassToString(h.Class))
}
