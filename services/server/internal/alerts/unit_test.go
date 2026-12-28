package alerts

import (
	"errors"
	"reflect"
	"testing"

	"pointer/server/internal/identity"
)

func TestParseCodeUsageFilter(t *testing.T) {
	verdicts, unanalyzed, err := ParseCodeUsageFilter("")
	if err != nil || verdicts != nil || unanalyzed {
		t.Fatalf("empty: got (%v, %v, %v)", verdicts, unanalyzed, err)
	}

	verdicts, unanalyzed, err = ParseCodeUsageFilter("used, possibly_used, used, unanalyzed")
	if err != nil {
		t.Fatalf("valid CSV returned err: %v", err)
	}
	if !unanalyzed {
		t.Errorf("expected includeUnanalyzed=true")
	}
	want := []string{"used", "possibly_used"}
	if !reflect.DeepEqual(verdicts, want) {
		t.Errorf("verdicts = %v, want %v", verdicts, want)
	}

	if _, _, err := ParseCodeUsageFilter("used,bogus"); !errors.Is(err, identity.Invalid) {
		t.Errorf("expected identity.Invalid for bogus token, got %v", err)
	}
}

func TestUrgencyBoundaries(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	tests := []struct {
		name  string
		score *float64
		kev   bool
		want  string
	}{
		{"kev without score", nil, true, "immediate"},
		{"score 9.0", f(9.0), false, "immediate"},
		{"score 8.9", f(8.9), false, "daily"},
		{"score 7.0", f(7.0), false, "daily"},
		{"score 6.9", f(6.9), false, "watch"},
		{"score 0.0", f(0.0), false, "watch"},
		{"nil score no kev", nil, false, "watch"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Urgency(tc.score, tc.kev); got != tc.want {
				t.Errorf("Urgency = %q, want %q", got, tc.want)
			}
		})
	}
}
