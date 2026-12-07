package main

import (
	"context"
	"fmt"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func main() {
	m := dns.NewMsg(dnsutil.Fqdn("grayserviceplumbing.com"), dns.TypeA)
	m.RecursionDesired = true

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c := dns.NewClient()
	resp, _, err := c.Exchange(ctx, m, "udp", "1.1.1.1:53")
	if err != nil {
		panic(err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		panic(fmt.Sprintf("DNS query failed with rcode: %d", resp.Rcode))
	}

	for _, ans := range resp.Answer {
		if a, ok := ans.(*dns.A); ok {
			fmt.Println("IP:", a.Addr.String())
			fmt.Println("TTL:", a.Hdr.TTL)
		}
	}
}
