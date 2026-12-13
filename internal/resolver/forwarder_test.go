package resolver

import (
	"errors"
	"testing"

	"codeberg.org/miekg/dns"
)

// question builds a question RR the same way a real query carries one.
func question(name string, qtype, class uint16) dns.RR {
	return dns.NewMsg(name, qtype, class).Question[0]
}

func TestCheckQuestion(t *testing.T) {
	want := question("example.com", dns.TypeA, dns.ClassINET)

	tests := []struct {
		name  string
		got   []dns.RR
		match bool
	}{
		{"identical", []dns.RR{question("example.com.", dns.TypeA, dns.ClassINET)}, true},
		{"different case", []dns.RR{question("EXAMPLE.com.", dns.TypeA, dns.ClassINET)}, true},
		{"different name", []dns.RR{question("example.org.", dns.TypeA, dns.ClassINET)}, false},
		{"name with same suffix", []dns.RR{question("notexample.com.", dns.TypeA, dns.ClassINET)}, false},
		{"different type", []dns.RR{question("example.com.", dns.TypeAAAA, dns.ClassINET)}, false},
		{"different class", []dns.RR{question("example.com.", dns.TypeA, dns.ClassCHAOS)}, false},
		{"no question", nil, false},
		{"two questions", []dns.RR{want, want}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkQuestion(want, tt.got)
			if tt.match {
				if err != nil {
					t.Errorf("checkQuestion() = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, ErrQuestionMismatch) {
				t.Errorf("checkQuestion() = %v, want ErrQuestionMismatch", err)
			}
		})
	}
}
