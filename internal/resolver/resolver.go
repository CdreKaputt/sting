// Package resolver answers DNS queries. The Resolver interface is what the
// server depends on.
package resolver

import (
	"context"

	"codeberg.org/miekg/dns"
)

// Resolver answers a DNS query.
//
// The contract every implementation keeps:
//   - A non-nil reply is ready to send: it carries req's ID and question. The
//     caller only adjusts it for transport (such as truncating for UDP).
//   - Any rcode is an answer. NXDOMAIN, NODATA and an upstream's SERVFAIL are
//     returned as a reply with a nil error.
//   - A non-nil error means no answer could be produced; the caller replies
//     SERVFAIL.
//   - req is not modified in any way the caller can observe.
//   - It is safe to call from many goroutines at once.
type Resolver interface {
	Resolve(ctx context.Context, req *dns.Msg) (*dns.Msg, error)
}
