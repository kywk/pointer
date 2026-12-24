package coordinate

import "testing"

func TestDoubtRanksBetweenEffectAndSafety(t *testing.T) {
	const key = "maven/org.example/ledger"
	in := func(status string) Span { return Span{From: "1.0", Before: "2.0", Status: status} }
	exact := Span{Exact: "1.4", Status: Unknown}
	for _, c := range []struct {
		spans []Span
		want  string
	}{
		{[]Span{in(Unaffected), in(Unknown)}, Unknown},
		{[]Span{in(Unknown), in(Unaffected)}, Unknown},
		{[]Span{in(Unknown), in(Affected)}, Affected},
		{[]Span{exact, in(Affected)}, Affected},
		{[]Span{in(Unaffected), exact}, Unknown},
	} {
		if got, _, err := Check(key, "1.4", c.spans, Unaffected); err != nil || got != c.want {
			t.Errorf("%+v: got %s, %v", c.spans, got, err)
		}
	}
}
