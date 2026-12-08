package main

import (
	"context"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

const (
	listenAddr = "127.0.0.1:8053"
	upstream   = "1.1.1.1:53"
)

func main() {
	client := dns.NewClient()
	client.ReadTimeout = 2 * time.Second
	client.WriteTimeout = 2 * time.Second

	handler := dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
		if err := r.Unpack(); err != nil {
			log.Printf("unpack error: %v", err)
			dnsutil.SetReply(r)
			r.Rcode = dns.RcodeFormatError
			_ = r.Pack()
			_, _ = io.Copy(w, r)
			return
		}

		if len(r.Question) == 0 {
			dnsutil.SetReply(r)
			r.Rcode = dns.RcodeFormatError
			if err := r.Pack(); err != nil {
				log.Printf("pack error: %v", err)
				return
			}
			_, _ = io.Copy(w, r)
			return
		}

		network := "udp"
		if w.LocalAddr().Network() == "tcp" {
			network = "tcp"
		}

		qCtx, cancel := context.WithTimeout(ctx, 2*time.Millisecond)
		defer cancel()

		resp, _, err := client.Exchange(qCtx, r, network, upstream)
		if err != nil {
			log.Printf("upstream error for %s: %v", r.Question[0].Header().Name, err)
			dnsutil.SetReply(r)
			r.Rcode = dns.RcodeFormatError
			if err := r.Pack(); err != nil {
				log.Printf("pack error: %v", err)
				return
			}
			_, _ = io.Copy(w, r)
			return
		}

		resp.ID = r.ID
		if err := resp.Pack(); err != nil {
			log.Printf("failed to pack upstream response: %v", err)
			return
		}
		if _, err := io.Copy(w, resp); err != nil {
			log.Printf("failed to write response: %v", err)
		}
	})

	udpServer := dns.NewServer()
	udpServer.Addr = listenAddr
	udpServer.Net = "udp"
	udpServer.Handler = handler

	tcpServer := dns.NewServer()
	tcpServer.Addr = listenAddr
	tcpServer.Net = "tcp"
	tcpServer.Handler = handler

	go func() {
		log.Printf("Starting UDP forwarder on %s -> %s", listenAddr, upstream)
		if err := udpServer.ListenAndServe(); err != nil {
			log.Fatalf("UDP server failed: %v", err)
		}
	}()

	go func() {
		log.Printf("Starting TCP forwarder on %s -> %s", listenAddr, upstream)
		if err := tcpServer.ListenAndServe(); err != nil {
			log.Fatalf("TCP server failed: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	udpServer.Shutdown(shutdownCtx)
	tcpServer.Shutdown(shutdownCtx)
}
