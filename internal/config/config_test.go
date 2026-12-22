package config

import (
	"errors"
	"flag"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(nil, io.Discard)
	if err != nil {
		t.Fatalf("Load(nil) error: %v", err)
	}
	want := Config{
		Listen:          netip.MustParseAddrPort("127.0.0.1:8053"),
		Upstream:        netip.MustParseAddrPort("1.1.1.1:53"),
		UpstreamTimeout: 2 * time.Second,
		LogLevel:        slog.LevelInfo,
	}
	if cfg != want {
		t.Errorf("Load(nil) = %+v, want %+v", cfg, want)
	}
}

func TestLoad(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		check   func(Config) bool // only consulted when no error is expected
		wantErr string            // substring of the expected error; empty means success
	}{
		{
			name: "all flags",
			args: []string{"-listen", "0.0.0.0:53", "-upstream", "9.9.9.9:53", "-upstream-timeout", "1500ms", "-log-level", "debug"},
			check: func(c Config) bool {
				return c.Listen.Port() == 53 &&
					c.Upstream.Addr().String() == "9.9.9.9" &&
					c.UpstreamTimeout == 1500*time.Millisecond &&
					c.LogLevel == slog.LevelDebug
			},
		},
		{
			name:  "IPv6 upstream",
			args:  []string{"-upstream", "[2606:4700:4700::1111]:53"},
			check: func(c Config) bool { return c.Upstream.Addr().Is6() },
		},
		{name: "upstream without port", args: []string{"-upstream", "1.1.1.1"}, wantErr: "-upstream"},
		{name: "hostname upstream", args: []string{"-upstream", "dns.example:53"}, wantErr: "-upstream"},
		{name: "unspecified upstream", args: []string{"-upstream", "0.0.0.0:53"}, wantErr: "not a usable address"},
		{name: "zero listen port", args: []string{"-listen", "127.0.0.1:0"}, wantErr: "listen: port"},
		{name: "zero timeout", args: []string{"-upstream-timeout", "0s"}, wantErr: "upstream-timeout"},
		{name: "timeout too long", args: []string{"-upstream-timeout", "3s"}, wantErr: "upstream-timeout"},
		{name: "bad log level", args: []string{"-log-level", "loud"}, wantErr: "-log-level"},
		{name: "unknown flag", args: []string{"-verbose"}, wantErr: "verbose"},
		{name: "stray argument", args: []string{"extra"}, wantErr: "unexpected arguments"},
		{
			name: "all flags",
			args: []string{"-listen", "0.0.0.0:53", "-upstream", "9.9.9.9:53", "-upstream-timeout",
				"1500ms", "-log-level", "debug", "-blocklist", "lists/ads.txt"},
			check: func(c Config) bool {
				return c.Listen.Port() == 53 &&
					c.Upstream.Addr().String() == "9.9.9.9" &&
					c.UpstreamTimeout == 1500*time.Millisecond &&
					c.LogLevel == slog.LevelDebug &&
					c.Blocklist == "lists/ads.txt"
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Load(tt.args, io.Discard)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Load(%q) error = %v, want one containing %q", tt.args, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load(%q) error: %v", tt.args, err)
			}
			if !tt.check(cfg) {
				t.Errorf("Load(%q) = %+v, which fails the check", tt.args, cfg)
			}
		})
	}
}

func TestLoadReportsAllProblems(t *testing.T) {
	_, err := Load([]string{"-listen", "127.0.0.1:0", "-upstream-timeout", "10s"}, io.Discard)
	for _, want := range []string{"listen", "upstream-timeout"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want it to mention %q", err, want)
		}
	}
}

func TestLoadHelp(t *testing.T) {
	var usage strings.Builder
	_, err := Load([]string{"-h"}, &usage)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("Load(-h) error = %v, want flag.ErrHelp", err)
	}
	if !strings.Contains(usage.String(), "-upstream") {
		t.Errorf("usage output %q does not list the flags", usage.String())
	}
}
