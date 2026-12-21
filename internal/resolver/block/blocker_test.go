package block

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/CdreKaputt/sting/internal/resolver"
)

// matchExact is a Matcher that lists names exactly as written, so these
// tests don't depend on the blocklist package's matching rules.
type matchExact map[string]bool

func (m matchExact) Match(name string) bool { return m[name] }

// fakeNext is the Resolver that New wraps. It records whether it was called
// and returns a fixed Result and error.
type fakeNext struct {
	called bool
	res    resolver.Result
	err    error
}

func (f *fakeNext) Resolve(ctx context.Context, req *dns.Msg) (resolver.Result, error) {
	f.called = true
	return f.res, f.err
}

// wireQuery returns a query for name that has been packed and unpacked, like
// one the server hands to its resolver, with its wire bytes still in Data.
func wireQuery(t *testing.T, name string, udpSize uint16) *dns.Msg {
	t.Helper()
	m := dns.NewMsg(name, dns.TypeA)
	m.ID = 4242
	m.UDPSize = udpSize
	if err := m.Pack(); err != nil {
		t.Fatalf("pack query: %v", err)
	}
	req := &dns.Msg{Data: append([]byte(nil), m.Data...)}
	if err := req.Unpack(); err != nil {
		t.Fatalf("unpack query: %v", err)
	}
	return req
}

func TestResolverBlocksListedName(t *testing.T) {
	next := &fakeNext{}
	b := New(matchExact{"ads.example.com.": true}, next)
	req := wireQuery(t, "ads.example.com.", 0)

	res, err := b.Resolve(context.Background(), req)
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if next.called {
		t.Error("Resolve passed a blocked query to the next resolver")
	}
	if res.Source != resolver.SourceBlocked {
		t.Errorf("Source = %v, want %v", res.Source, resolver.SourceBlocked)
	}

	reply := res.Reply
	if reply.Rcode != dns.RcodeNameError {
		t.Errorf("rcode = %s, want NXDOMAIN", dnsutil.RcodeToString(reply.Rcode))
	}
	if reply.ID != req.ID || !reply.Response || !reply.RecursionAvailable {
		t.Errorf("reply ID=%d QR=%v RA=%v, want ID %d with QR and RA set", reply.ID, reply.Response, reply.RecursionAvailable, req.ID)
	}
	if len(reply.Question) != 1 || !dns.EqualName(reply.Question[0].Header().Name, "ads.example.com.") {
		t.Errorf("reply question = %v, want the query's question", reply.Question)
	}
	if len(reply.Answer)+len(reply.Ns)+len(reply.Extra) != 0 {
		t.Errorf("reply has records, want empty sections: %v", reply)
	}
}

func TestResolverPassesOtherNamesOn(t *testing.T) {
	want := resolver.Result{Reply: new(dns.Msg), Source: resolver.SourceForwarded}
	next := &fakeNext{res: want}
	b := New(matchExact{"ads.example.com.": true}, next)

	res, err := b.Resolve(context.Background(), wireQuery(t, "example.com.", 0))
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if !next.called {
		t.Fatal("Resolve did not call the next resolver")
	}
	if res != want {
		t.Errorf("Resolve() = %+v, want the next resolver's Result %+v unchanged", res, want)
	}
}

func TestResolverPassesErrorsOn(t *testing.T) {
	upstreamDown := errors.New("upstream down")
	b := New(matchExact{}, &fakeNext{err: upstreamDown})

	res, err := b.Resolve(context.Background(), wireQuery(t, "example.com.", 0))
	if !errors.Is(err, upstreamDown) {
		t.Errorf("Resolve() error = %v, want %v", err, upstreamDown)
	}
	if res != (resolver.Result{}) {
		t.Errorf("Resolve() = %+v with an error, want the zero Result", res)
	}
}

func TestResolverDoesNotModifyRequest(t *testing.T) {
	b := New(matchExact{"ads.example.com.": true}, &fakeNext{})
	req := wireQuery(t, "ads.example.com.", 1232)
	wire := bytes.Clone(req.Data)

	res, err := b.Resolve(context.Background(), req)
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	// The server packs the reply before sending it. That must not touch the
	// request's wire bytes, which a shallow Copy of req would share.
	if err := res.Reply.Pack(); err != nil {
		t.Fatalf("pack reply: %v", err)
	}
	if !bytes.Equal(req.Data, wire) {
		t.Error("packing the reply changed the request's wire bytes")
	}
	if req.Response || req.Rcode != dns.RcodeSuccess {
		t.Errorf("request header changed: QR=%v rcode=%d", req.Response, req.Rcode)
	}
}

func TestResolverMirrorsEDNS(t *testing.T) {
	tests := []struct {
		name    string
		udpSize uint16
	}{
		{"no EDNS", 0},
		{"EDNS 1232", 1232},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := New(matchExact{"ads.example.com.": true}, &fakeNext{})
			res, err := b.Resolve(context.Background(), wireQuery(t, "ads.example.com.", tt.udpSize))
			if err != nil {
				t.Fatalf("Resolve() error: %v", err)
			}
			if got := res.Reply.UDPSize; got != tt.udpSize {
				t.Errorf("reply UDPSize = %d, want %d to match the query", got, tt.udpSize)
			}
		})
	}
}

func TestResolverRejectsBadQuestionCount(t *testing.T) {
	next := &fakeNext{}
	b := New(matchExact{}, next)
	if _, err := b.Resolve(context.Background(), new(dns.Msg)); err == nil {
		t.Error("Resolve() succeeded with no question, want an error")
	}
	if next.called {
		t.Error("Resolve passed a query with no question to the next resolver")
	}
}

func TestResolverCopiesHeaderFromQuery(t *testing.T) {
	tests := []struct {
		name   string
		opcode uint8
		cd     bool
	}{
		{"query with CD", dns.OpcodeQuery, true},
		{"notify", dns.OpcodeNotify, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := dns.NewMsg("ads.example.com.", dns.TypeA)
			m.Opcode = tt.opcode
			m.CheckingDisabled = tt.cd
			if err := m.Pack(); err != nil {
				t.Fatalf("pack query: %v", err)
			}
			req := &dns.Msg{Data: append([]byte(nil), m.Data...)}
			if err := req.Unpack(); err != nil {
				t.Fatalf("unpack query: %v", err)
			}

			b := New(matchExact{"ads.example.com.": true}, &fakeNext{})
			res, err := b.Resolve(context.Background(), req)
			if err != nil {
				t.Fatalf("Resolve() error: %v", err)
			}
			if got := res.Reply; got.Opcode != tt.opcode || got.CheckingDisabled != tt.cd {
				t.Errorf("reply opcode=%d CD=%v, want opcode %d and CD %v as in the query", got.Opcode, got.CheckingDisabled, tt.opcode, tt.cd)
			}
		})
	}
}
