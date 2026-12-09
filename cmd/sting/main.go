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

func main() {
	handler := dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
		dnsutil.SetReply(r)
		r.Rcode = dns.RcodeRefused
		r.Pack()
		io.Copy(w, r)
	})

	server := dns.NewServer()
	server.Addr = listenAddr
	server.Net = "udp"
	server.Handler = handler

	log.Printf("listening on %s", listenAddr)
	log.Fatal(server.ListenAndServe())
}
