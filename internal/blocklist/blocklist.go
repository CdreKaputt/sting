// Package blocklist reads lists of domains and checks names against them.
//
// A list file has one domain per line. Blank lines are ignored, and a # starts
// a comment that runs to the end of the line. Listing a domain also lists all
// of its subdomains, so doubleclick.net covers ad.doubleclick.net but not
// notdoubleclick.net.
//
// The package works on plain strings and knows nothing about DNS messages.
package blocklist

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// List is a set of domains. It is safe for concurrent use, because it is never
// modified after Parse returns it.
type List struct {
	domains map[string]struct{}
}

// Parse reads a list from r. It fails on the first line that holds more than
// one word, reporting its line number.
func Parse(r io.Reader) (*List, error) {
	domains := make(map[string]struct{})
	sc := bufio.NewScanner(r)
	for i := 1; sc.Scan(); i++ {
		line, _, _ := strings.Cut(sc.Text(), "#")

		fields := strings.Fields(line)
		switch len(fields) {
		case 0: // blank or only a comment
		case 1:
			d := normalize(fields[0])
			domains[d] = struct{}{}
		default:
			return nil, fmt.Errorf("line %d: want one domain, got %q", i, strings.Join(fields, " "))
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read list: %w", err)
	}
	return &List{domains: domains}, nil
}

// Len returns the number of domains on the list.
func (l *List) Len() int {
	return len(l.domains)
}

// Match reports whether name or one of its parent domains is on the list. The
// name may be in any case and may end with a dot.
func (l *List) Match(name string) bool {
	name = normalize(name)
	for name != "" {
		if _, ok := l.domains[name]; ok {
			return true
		}
		_, parent, found := strings.Cut(name, ".")
		if !found {
			break
		}
		name = parent
	}
	return false
}

// normalize lowercases name and removes one trailing dot, so that
// "Ads.Example.com." and "ads.example.com" become the same key. DNS names are
// case-insensitive for ASCII letters only (RFC 4343), so other bytes are left
// alone. strings.ToLower would rewrite bytes that aren't valid UTF-8.
func normalize(name string) string {
	name = strings.TrimSuffix(name, ".")

	var b strings.Builder
	b.Grow(len(name)) // allocate space upfront

	for n := range len(name) {
		c := name[n]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}
