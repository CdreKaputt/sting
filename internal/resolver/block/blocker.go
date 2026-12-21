// Package block implements a [resolver.Resolver] that answers NXDOMAIN for
// names on a list, such as a *blocklist.List, and passes other queries on to
// another Resolver.
package block

import (
	"context"
	"fmt"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/CdreKaputt/sting/internal/resolver"
)

// Matcher decides whether a name is on a list. A *blocklist.List is one.
type Matcher interface {
	// Match reports whether name, or a domain it belongs to, is on the list.
	// The name comes from the query as is, so it may be in any case and
	// usually ends with a dot.
	Match(name string) bool
}

// Resolver answers NXDOMAIN for names its Matcher lists, and passes every
// other query to the next Resolver. It is safe for concurrent use if its
// Matcher is.
type Resolver struct {
	list Matcher
	next resolver.Resolver
}

var _ resolver.Resolver = (*Resolver)(nil)

// New returns a Resolver that blocks the names list matches and sends the
// rest to next.
func New(list Matcher, next resolver.Resolver) *Resolver {
	return &Resolver{
		list: list,
		next: next,
	}
}

// Resolve answers a listed name with NXDOMAIN and [resolver.SourceBlocked].
// Any other query goes to the next Resolver, whose Result is returned
// unchanged.
func (r *Resolver) Resolve(ctx context.Context, req *dns.Msg) (resolver.Result, error) {
	if n := len(req.Question); n != 1 {
		return resolver.Result{}, fmt.Errorf("query has %d questions, want 1", n)
	}
	if r.list.Match(req.Question[0].Header().Name) {
		return resolver.Result{Reply: nxdomain(req), Source: resolver.SourceBlocked}, nil
	}
	return r.next.Resolve(ctx, req)
}

// nxdomain returns an NXDOMAIN reply to req. The reply has no SOA record, so
// clients won't cache it.
func nxdomain(req *dns.Msg) *dns.Msg {
	// Take only the header and question from req. A Copy would share req's
	// wire bytes, and packing the reply would overwrite them. The question is
	// shared but never modified.
	m := &dns.Msg{MsgHeader: req.MsgHeader, Question: req.Question}

	dnsutil.SetReply(m)         // keeps the ID, EDNS size and DO bit
	m.RecursionAvailable = true // SetReply clears RA, so we set it here
	m.Rcode = dns.RcodeNameError
	return m
}
