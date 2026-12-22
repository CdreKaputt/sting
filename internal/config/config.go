// Package config loads and validates Sting's settings.
//
// Settings come from command-line flags for now. Callers only ever receive a
// validated Config, so a config file or environment variables can be added
// inside Load later without changing any caller.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"time"
)

// MaxUpstreamTimeout is the longest upstream timeout Load accepts. The server
// closes idle TCP connections after 3 seconds, so a longer timeout would let a
// dead upstream's SERVFAIL arrive after a TCP client's connection had closed.
const MaxUpstreamTimeout = 2500 * time.Millisecond

const (
	defaultListen          = "127.0.0.1:8053"
	defaultUpstream        = "1.1.1.1:53"
	defaultUpstreamTimeout = 2 * time.Second
	defaultLogLevel        = slog.LevelInfo
)

// Config holds Sting's settings. Load returns one only after it passes
// Validate.
type Config struct {
	Listen          netip.AddrPort // where the DNS server listens, over UDP and TCP
	Upstream        netip.AddrPort // the resolver queries are forwarded to
	UpstreamTimeout time.Duration  // how long to wait for each upstream exchange
	LogLevel        slog.Level     // the lowest level that gets logged
	Blocklist       string         // path to a blocklist file, or empty to block nothing
}

// Load parses args, normally os.Args[1:], into a Config and validates it.
//
// If args ask for help (-h), Load writes usage to usage and returns
// [flag.ErrHelp]. Load prints nothing else; every other problem is returned as
// an error.
func Load(args []string, usage io.Writer) (Config, error) {
	var cfg Config

	fs := flag.NewFlagSet("sting", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the caller reports errors
	fs.TextVar(&cfg.Listen, "listen", netip.MustParseAddrPort(defaultListen), "`address:port` to serve DNS on, over UDP and TCP")
	fs.TextVar(&cfg.Upstream, "upstream", netip.MustParseAddrPort(defaultUpstream), "upstream resolver `address:port`")
	fs.DurationVar(&cfg.UpstreamTimeout, "upstream-timeout", defaultUpstreamTimeout, "how long to wait for the upstream")
	fs.TextVar(&cfg.LogLevel, "log-level", defaultLogLevel, "lowest log `level` to show: debug, info, warn or error")
	fs.StringVar(&cfg.Blocklist, "blocklist", "", "`path` to a file of domains to block, one per line (default: block nothing")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(usage)
			fs.Usage()
		}
		return Config{}, err
	}
	if fs.NArg() > 0 {
		return Config{}, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate reports every problem with c, or returns nil if c is usable.
func (c Config) Validate() error {
	var errs []error
	if c.Listen.Port() == 0 {
		errs = append(errs, errors.New("listen: port must not be 0"))
	}
	if c.Upstream.Port() == 0 {
		errs = append(errs, errors.New("upstream: port must not be 0"))
	}
	if c.Upstream.Addr().IsUnspecified() {
		errs = append(errs, fmt.Errorf("upstream: %s is not a usable address", c.Upstream.Addr()))
	}
	if c.UpstreamTimeout <= 0 || c.UpstreamTimeout > MaxUpstreamTimeout {
		errs = append(errs, fmt.Errorf("upstream-timeout: %s is outside (0, %s]", c.UpstreamTimeout, MaxUpstreamTimeout))
	}
	return errors.Join(errs...)
}
