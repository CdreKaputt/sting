package blocklist

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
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

   spaced.example   # the spaces around the name are part of the test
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

func TestParseRejectsInvalidLines(t *testing.T) {
	tests := []struct {
		name    string
		line    string
		wantErr string
	}{
		{"hosts format", "0.0.0.0 ads.example.com", "want one domain"},
		{"two domains", "a.example b.example", "want one domain"},
		{"wildcard", "*.example.com", "invalid character"},
		{"adblock format", "||ads.example.com^", "invalid character"},
		{"URL", "https://ads.example.com/", "invalid character"},
		{"empty label", "ads..example.com", "empty label"},
		{"leading dot", ".example.com", "empty label"},
		{"two trailing dots", "a.example..", "empty label"},
		{"only a dot", ".", "empty domain"},
		{"long label", strings.Repeat("a", 64) + ".example", "label longer"},
		{"long name", strings.Repeat("abcdefghi.", 26) + "example", "longer than 253"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, err := Parse(strings.NewReader("good.example\n" + tt.line + "\n"))
			if err == nil {
				t.Fatalf("Parse(%q) succeeded, want an error", tt.line)
			}
			if l != nil {
				t.Errorf("Parse(%q) list = %v, want nil with an error", tt.line, l)
			}
			if msg := err.Error(); !strings.Contains(msg, "line 2") || !strings.Contains(msg, tt.wantErr) {
				t.Errorf("Parse(%q) error = %q, want line 2 and %q", tt.line, msg, tt.wantErr)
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

func TestLoad(t *testing.T) {
	l, err := Load("testdata/blocklist.txt")
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if got, want := l.Len(), 4; got != want {
		t.Errorf("Len() = %d, want %d", got, want)
	}
	if !l.Match("www.tracker.example.org.") {
		t.Error("a mixed-case entry with a trailing dot did not match")
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load("testdata/missing.txt")
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Load() error = %v, want fs.ErrNotExist", err)
	}
	if err == nil || !strings.Contains(err.Error(), "testdata/missing.txt") {
		t.Errorf("Load() error = %v, want it to name the path", err)
	}
}

func TestLoadNamesPathAndLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.txt")
	writeFile(t, path, "good.example\n\nbad domain\n")
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), path+": line 3") {
		t.Errorf("Load() error = %v, want it to start with %q", err, path+": line 3")
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
