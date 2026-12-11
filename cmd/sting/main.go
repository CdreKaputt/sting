package main

import (
	"context"
	"io"
	"log"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

const (
	listenAddr      = "127.0.0.1:8053"
	upstream        = "1.1.1.1:53"
	upstreamTimeout = 2 * time.Second
)

func newUpstreamClient() *dns.Client {
	c := dns.NewClient()
	c.ReadTimeout = upstreamTimeout
	c.WriteTimeout = upstreamTimeout
	return c
}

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

func forward(ctx context.Context, client *dns.Client, r *dns.Msg) (*dns.Msg, error) {
	q := r.Copy() // shallow copy: same question, flags, and EDNS size
	q.ID = dns.ID()
	q.Data = nil // drop the client's wire bytes so Exchange packs our version

	resp, _, err := client.Exchange(ctx, q, "udp", upstream)
	if err != nil {
		return nil, err
	}
	resp.ID = r.ID // the client expects to see its own ID
	return resp, nil
}

func newHandler(client *dns.Client) dns.HandlerFunc {
	return func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
		if err := r.Unpack(); err != nil {
			log.Printf("unpack error: %v", err)
			writeRcode(w, r, dns.RcodeFormatError)
			return
		}

		resp, err := forward(ctx, client, r)
		if err != nil {
			log.Printf("upstream error for %s: %v", r.Question[0].Header().Name, err)
			writeRcode(w, r, dns.RcodeServerFailure)
			return
		}

		if err := resp.Pack(); err != nil {
			log.Printf("pack upstream response: %v", err)
			writeRcode(w, r, dns.RcodeServerFailure)
			return
		}
		if _, err := io.Copy(w, resp); err != nil {
			log.Printf("write response: %v", err)
		}
	}
}

func main() {
	handler := newHandler(newUpstreamClient())

	server := dns.NewServer()
	server.Addr = listenAddr
	server.Net = "udp"
	server.Handler = handler

	log.Printf("forwarding %s -> %s", listenAddr, upstream)
	log.Fatal(server.ListenAndServe())
}
