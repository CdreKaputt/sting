// Command sting is a DNS forwarder for a home network.
//
// Run sting -h to list its flags.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/CdreKaputt/sting/internal/config"
	"github.com/CdreKaputt/sting/internal/resolver"
	"github.com/CdreKaputt/sting/internal/server"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "sting:", err)
		os.Exit(1)
	}
}

// run starts Sting with the given command-line arguments and blocks until it
// is told to stop. Keeping this out of main means deferred calls run before
// the process exits.
func run(args []string) error {
	cfg, err := config.Load(args, os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.LogLevel}))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	res := resolver.NewForwarder(cfg.Upstream, cfg.UpstreamTimeout)
	srv := server.New(cfg.Listen, res, logger)

	logger.Info("starting", "listen", cfg.Listen, "upstream", cfg.Upstream, "upstream_timeout", cfg.UpstreamTimeout, "log_level", cfg.LogLevel)
	return srv.Run(ctx)
}
