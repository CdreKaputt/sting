package resolver

import "testing"

func TestSourceString(t *testing.T) {
	tests := []struct {
		s    Source
		want string
	}{
		{SourceUnknown, "unknown"},
		{SourceForwarded, "forwarded"},
		{SourceBlocked, "blocked"},
		{Source(99), "Source(99)"},
	}
	for _, tt := range tests {
		if got := tt.s.String(); got != tt.want {
			t.Errorf("Source(%d).String() = %q, want %q", int(tt.s), got, tt.want)
		}
	}
}
