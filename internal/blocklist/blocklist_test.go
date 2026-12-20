package blocklist

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func mustParse(t *testing.T, text string) *List {
	t.Helper()
	l, err := Parse(strings.NewReader(text))
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	return l
}

func TestMatch(t *testing.T) {
	l := mustParse(t, "ads.example.com\ndoubleclick.net\n")

	tests := []struct {
		name string
		want bool
	}{
		{"ads.example.com.", true},
		{"ads.example.com", true},        // no trailing dot
		{"x.ads.example.com.", true},     // subdomain
		{"a.b.c.ads.example.com.", true}, // deeper subdomain
		{"ADS.Example.COM.", true},       // case doesn't matter
		{"ad.doubleclick.net.", true},
		{"notads.example.com.", false}, // a suffix, but not a parent domain
		{"notdoubleclick.net.", false},
		{"example.com.", false}, // the parent of a listed name
		{"com.", false},
		{"ads.example.com.evil.", false}, // listed name in the middle
		{".", false},                     // the root
		{"", false},
	}
	for _, tt := range tests {
		if got := l.Match(tt.name); got != tt.want {
			t.Errorf("Match(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestMatchLeavesNonASCIIAlone(t *testing.T) {
	// "\xc4" isn't valid UTF-8. strings.ToLower would replace it with U+FFFD
	// rather than leave it alone. Only ASCII letters fold.
	if got := normalize("\xc4X.Example."); got != "\xc4x.example" {
		t.Errorf("normalize() = %q, want %q", got, "\xc4x.example")
	}
}

func TestParse(t *testing.T) {
	l := mustParse(t, `
# a full-line comment

   spaced.example
inline.example # a trailing comment
UPPER.Example.
dup.example
dup.example
under_score.example
`)
	if got, want := l.Len(), 5; got != want {
		t.Errorf("Len() = %d, want %d", got, want)
	}
	for _, name := range []string{"spaced.example", "inline.example", "upper.example", "dup.example", "under_score.example"} {
		if !l.Match(name) {
			t.Errorf("Match(%q) = false, want true", name)
		}
	}
}

func TestParseEmpty(t *testing.T) {
	if l := mustParse(t, "# nothing but comments\n\n"); l.Len() != 0 {
		t.Errorf("Len() = %d, want 0", l.Len())
	}
}

func TestParseRejectsTwoWords(t *testing.T) {
	tests := []struct {
		name string
		text string
	}{
		{"hosts format", "ok.example\n0.0.0.0 ads.example.com\n"},
		{"two domains", "ok.example\na.example b.example # comment\n"},
		{"after a comment line", "# header\n0.0.0.0 ads.example.com\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, err := Parse(strings.NewReader(tt.text))
			if err == nil {
				t.Fatalf("Parse() succeeded, want an error")
			}
			if l != nil {
				t.Errorf("Parse() list = %v, want nil with an error", l)
			}
			msg := err.Error()
			if !strings.Contains(msg, "line 2:") || !strings.Contains(msg, "want one domain") {
				t.Errorf("Parse() error = %q, want line 2 and %q", msg, "want one domain")
			}
		})
	}
}

func TestParseReadError(t *testing.T) {
	errBoom := errors.New("boom")
	r := io.MultiReader(strings.NewReader("ok.example\n"), iotest.ErrReader(errBoom))
	_, err := Parse(r)
	if !errors.Is(err, errBoom) {
		t.Errorf("Parse() error = %v, want it to wrap %v", err, errBoom)
	}
}
