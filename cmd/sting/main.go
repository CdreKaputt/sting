package main

import (
	"context"
	"log"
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

	res := resolver.NewForwarder(netip.MustParseAddrPort(upstream), upstreamTimeout)
	srv := server.New(netip.MustParseAddrPort(listenAddr), res)

	log.Printf("fowarding to %s", upstream)
	if err := srv.Run(ctx); err != nil {
		log.Fatal(err)
	}
}
