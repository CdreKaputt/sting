package main

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/CdreKaputt/sting/internal/resolver"
	"github.com/CdreKaputt/sting/internal/server"
)

const (
	listenAddr      = "127.0.0.1:8053"
	upstream        = "1.1.1.1:53"
	upstreamTimeout = 2 * time.Second
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelDebug,
	}))

	res := resolver.NewForwarder(netip.MustParseAddrPort(upstream), upstreamTimeout)
	srv := server.New(netip.MustParseAddrPort(listenAddr), res, logger)

	logger.Info("starting", "listen", listenAddr, "upstream", upstream, "upstream_timeout", upstreamTimeout)
	if err := srv.Run(ctx); err != nil {
		logger.Error("server stopped", "err", err)
		os.Exit(1)
	}
}
