package main

import (
	"context"
	"io"
	"log"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

const (
	listenAddr = "127.0.0.1:8053"
	upstream   = "1.1.1.1:53"
)

func writeRcode(w dns.ResponseWriter, r *dns.Msg, rcode uint16) {
	dnsutil.SetReply(r)
	r.Rcode = rcode
	if err := r.Pack(); err != nil {
		log.Printf("pack error: %v", err)
		return
	}
	if _, err := io.Copy(w, r); err != nil {
		log.Printf("write error: %v", err)
	}
}

func main() {
	client := dns.NewClient()

	handler := dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
		if err := r.Unpack(); err != nil {
			log.Printf("unpack error: %v", err)
			writeRcode(w, r, dns.RcodeFormatError)
			return
		}

		resp, _, err := client.Exchange(ctx, r, "udp", upstream)
		if err != nil {
			log.Printf("upstream error for %s: %v", r.Question[0].Header().Name, err)
			writeRcode(w, r, dns.RcodeServerFailure)
			return
		}

		if _, err := io.Copy(w, resp); err != nil {
			log.Printf("write response: %v", err)
		}
	})

	server := dns.NewServer()
	server.Addr = listenAddr
	server.Net = "udp"
	server.Handler = handler

	log.Printf("forwarding %s -> %s", listenAddr, upstream)
	log.Fatal(server.ListenAndServe())
}
