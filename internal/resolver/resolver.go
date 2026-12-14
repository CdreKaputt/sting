// Package resolver turns DNS queries into replies. [Resolver] is the
// interface every implementation satisfies, and [Forwarder] answers queries
// by asking an upstream server.
package resolver

import (
	"context"

	"codeberg.org/miekg/dns"
)

// Resolver answers a DNS query.
//
// Every implementation follows these rules:
//   - A non-nil reply is ready to send. It carries req's ID and question, and
//     the caller only adjusts it for transport, such as truncating it for UDP.
//   - Any rcode is an answer. NXDOMAIN, an empty NOERROR (NODATA) and an
//     upstream's SERVFAIL all come back as a reply with a nil error.
//   - A non-nil error means there is no answer, and the caller replies
//     SERVFAIL.
//   - Resolve does not modify req in any way the caller can observe.
//   - Resolve is safe for concurrent use.
type Resolver interface {
	Resolve(ctx context.Context, req *dns.Msg) (*dns.Msg, error)
}
