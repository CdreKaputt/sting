// Package resolver holds the Resolver interface and the Result it returns.
// Each implementation lives in its own subpackage, such as forward and block.
package resolver

import (
	"context"
	"fmt"

	"codeberg.org/miekg/dns"
)

// Source says how a [Result]'s reply was produced.
type Source int

// The zero Source is SourceUnknown, so a Resolver that forgets to set one is
// easy to spot in logs and tests.
const (
	SourceUnknown   Source = iota // no Resolver set a source
	SourceForwarded               // answered by the upstream server
	SourceBlocked                 // the name is on the blocklist
)

// String returns the lowercase name of s, such as "forwarded", for logs.
func (s Source) String() string {
	switch s {
	case SourceUnknown:
		return "unknown"
	case SourceForwarded:
		return "forwarded"
	case SourceBlocked:
		return "blocked"
	default:
		return fmt.Sprintf("Source(%d)", int(s))
	}
}

// Result is what a [Resolver] returns for a query that has an answer.
type Result struct {
	Reply  *dns.Msg // the reply to send
	Source Source   // how the reply was produced
}

// Resolver answers a DNS query.
//
// Every implementation follows these rules:
//   - When the error is nil, the Result's Reply is ready to send. It carries
//     req's ID and question, and the caller only adjusts it for transport,
//     such as truncating it for UDP.
//   - Any rcode is an answer. NXDOMAIN, an empty NOERROR (NODATA) and an
//     upstream's SERVFAIL all come back as a reply with a nil error.
//   - A non-nil error means there is no answer, and the caller replies
//     SERVFAIL. The Result is then the zero value.
//   - The Result's Source says how the reply was produced. A Resolver that
//     wraps another one either sets it or passes on the inner Source.
//   - Resolve does not modify req in any way the caller can observe.
//   - Resolve is safe for concurrent use.
type Resolver interface {
	Resolve(ctx context.Context, req *dns.Msg) (Result, error)
}
