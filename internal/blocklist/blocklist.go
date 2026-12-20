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
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	// maxNameLen is the longest domain name, in its usual text form without the
	// trailing dot (RFC 1035, section 2.3.4).
	maxNameLen = 253

	// maxLabelLen is the longest label (dot-separated segment).
	maxLabelLen = 63
)

// List is a set of domains. It is safe for concurrent use, because it is never
// modified after Parse or Load returns it.
type List struct {
	domains map[string]struct{}
}

// Load reads the list file at path. Errors name the path, and the line number
// for an invalid line.
func Load(path string) (*List, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err // err already names the path
	}
	defer f.Close()

	l, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return l, nil
}

// Parse reads a list from r. It fails on the first invalid line, reporting its
// line number.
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
			if err := validate(d); err != nil {
				return nil, fmt.Errorf("line %d: %q: %w", i, fields[0], err)
			}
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

// Len returns the number of domains on the list.
func (l *List) Len() int {
	return len(l.domains)
}

// validate checks that a normalized domain is a hostname a list can sensibly
// hold. It allows letters, digits, hyphens and underscores in each label.
func validate(domain string) error {
	if domain == "" {
		return errors.New("empty domain")
	}
	if len(domain) > maxNameLen {
		return fmt.Errorf("domain longer than %d characters", maxNameLen)
	}

	for label := range strings.SplitSeq(domain, ".") {
		if label == "" {
			return errors.New("empty label")
		}
		if len(label) > maxLabelLen {
			return fmt.Errorf("label longer than %d characters", maxLabelLen)
		}
		for i := range len(label) {
			if !isLabelByte(label[i]) {
				return fmt.Errorf("invalid character %q", label[i])
			}
		}
	}
	return nil
}

// isLabelByte reports whether c may appear in a label of a listed domain.
// Valid values are a-z, 0-9, - or _. Input is already lowercase.
func isLabelByte(c byte) bool {
	return 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_'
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
