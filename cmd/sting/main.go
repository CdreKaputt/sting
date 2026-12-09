package main

import (
	"context"
	"io"
	"log"

	"codeberg.org/miekg/dns"
)

const (
	listenAddr = "127.0.0.1:8053"
	upstream   = "1.1.1.1:53"
)

func main() {
	client := dns.NewClient()

	handler := dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
		if err := r.Unpack(); err != nil {
			log.Printf("unpack error: %v", err)
			return
		}

		resp, _, err := client.Exchange(ctx, r, "udp", upstream)
		if err != nil {
			log.Printf("upstream error: %v", err)
			return
		}

		io.Copy(w, resp)
	})

	server := dns.NewServer()
	server.Addr = listenAddr
	server.Net = "udp"
	server.Handler = handler

	log.Printf("forwarding %s -> %s", listenAddr, upstream)
	log.Fatal(server.ListenAndServe())
}
