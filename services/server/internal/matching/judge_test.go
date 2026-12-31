package matching

import (
	"bytes"
	"math/rand/v2"
	"slices"
	"strconv"
	"testing"

	"pointer/server/internal/coordinate"
)

const maven, cpe = "maven/org.example/ledger", "cpe/example/ledger"

func ledger(version string) component {
	return component{ID: 1, Revision: 1, Service: 1, Category: "indirect", Name: "org.example/ledger", Identity: maven, Package: maven, Version: version}
}

func below(version string) []coordinate.Span {
	return []coordinate.Span{{Before: version, Status: coordinate.Affected}}
}

func says(document int64, spans []coordinate.Span) statement {
	return statement{Document: document, Revision: document * 10, Trust: "A", Key: maven, Name: "org.example/ledger", Otherwise: coordinate.Unaffected, Spans: spans}
}

func with(s statement, change func(*statement)) statement { change(&s); return s }

func noReview([]byte) (int64, string) { return 0, "" }

func TestVerdicts(t *testing.T) {
	product := func(s *statement) { s.Key, s.Name = cpe, "ledger" }
	cases := map[string]struct {
		component  component
		statements []statement
		verdict    string
		reason     string
		disputed   bool
	}{
		"in range":                      {ledger("1.4"), []statement{says(1, below("1.5"))}, confirmed, "version_in_range", false},
		"fixed version":                 {ledger("1.5"), []statement{says(1, below("1.5"))}, notAffected, "version_fixed", false},
		"before the range":              {ledger("1.0"), []statement{says(1, []coordinate.Span{{From: "1.2", Before: "1.5", Status: coordinate.Affected}})}, notAffected, "version_excluded", false},
		"missing version":               {ledger(""), []statement{says(1, below("1.5"))}, suspected, "missing_version", false},
		"wildcard version":              {ledger("2.x"), []statement{says(1, below("1.5"))}, suspected, "incomparable_version", false},
		"unlisted is unknown":           {ledger("1.6"), []statement{with(says(1, below("1.5")), func(s *statement) { s.Otherwise = coordinate.Unknown })}, undetermined, "unlisted_version", false},
		"unlisted cannot exclude":       {ledger("1.6"), []statement{with(says(1, below("1.5")), func(s *statement) { s.Otherwise = coordinate.Unknown }), says(2, below("1.5"))}, undetermined, "unlisted_version", false},
		"unlisted with missing release": {ledger("1.6"), []statement{with(says(1, below("1.5")), func(s *statement) { s.Otherwise = coordinate.Unknown }), with(says(2, below("1.5")), func(s *statement) { s.Release = "3.20" })}, suspected, "missing_release", false},
		"unlisted with conditional":     {ledger("1.6"), []statement{with(says(1, below("1.5")), func(s *statement) { s.Otherwise = coordinate.Unknown }), with(says(2, below("1.7")), func(s *statement) { s.Conditional = true })}, suspected, "platform_condition", false},
		"sources conflict":              {ledger("1.4"), []statement{says(1, below("1.5")), says(2, below("1.3"))}, suspected, "source_conflict", true},
		"two sources agree":             {ledger("1.4"), []statement{says(1, below("1.5")), says(2, below("1.6"))}, confirmed, "version_in_range", false},
		"one document, two ranges": {ledger("1.4"), []statement{says(1, below("1.3")),
			says(1, []coordinate.Span{{From: "1.4", Before: "1.5", Status: coordinate.Affected}})}, confirmed, "version_in_range", false},
		"platform condition": {ledger("1.4"), []statement{with(says(1, below("1.5")), func(s *statement) { s.Conditional = true })}, suspected, "platform_condition", false},
		"other ecosystem": {component{Name: "ledger", Identity: "npm/ledger", Package: "npm/ledger", Version: "1.4"},
			[]statement{says(1, below("1.5"))}, "", "", false},
		"product range on an indexed package": {func() component { c := ledger("1.4"); c.Product = cpe; return c }(),
			[]statement{with(says(1, below("1.5")), product)}, suspected, "identity_uncertain", false},
		"package statement outranks product": {func() component { c := ledger("1.5"); c.Product = cpe; return c }(),
			[]statement{with(says(1, below("2.0")), product), says(2, below("1.5"))}, notAffected, "version_fixed", false},
		"product without a package": {component{Name: "ledger", Identity: cpe, Product: cpe, Version: "1.4"},
			[]statement{with(says(1, below("1.5")), product)}, confirmed, "version_in_range", false},
		"name only": {component{Name: "Ledger", Identity: "name/ledger", Version: "1.4"},
			[]statement{with(says(1, below("1.5")), product)}, suspected, "identity_uncertain", false},
		"name only cannot exclude": {component{Name: "Ledger", Identity: "name/ledger", Version: "1.6"},
			[]statement{with(says(1, below("1.5")), product)}, "", "", false},
		"name only unlisted is not emitted": {component{Name: "Ledger", Identity: "name/ledger", Version: "1.6"},
			[]statement{with(says(1, below("1.5")), func(s *statement) { product(s); s.Otherwise = coordinate.Unknown })}, "", "", false},
	}
	for name, test := range cases {
		j, ok := judge(test.component, test.statements, nil, nil, noReview)
		if !ok && test.verdict == "" {
			continue
		}
		if j.Verdict != test.verdict || j.Reason != test.reason || j.Disputed != test.disputed {
			t.Errorf("%s: %s %s disputed=%v, want %s %s", name, j.Verdict, j.Reason, j.Disputed, test.verdict, test.reason)
		}
		if j.Verdict != confirmed && j.Urgency != "none" {
			t.Errorf("%s: urgency %s without a confirmed match", name, j.Urgency)
		}
	}
}

func TestDistributionRelease(t *testing.T) {
	c := component{Name: "libssl3", Identity: "apk/alpine/openssl", Package: "apk/alpine/openssl", Version: "3.3.2-r1"}
	on := func(release, fixed string) statement {
		return statement{Document: 1, Revision: 1, Key: c.Package, Release: release, Otherwise: coordinate.Unaffected, Spans: below(fixed)}
	}
	statements := []statement{on("3.20", "3.3.2-r2"), on("3.21", "3.3.1-r0")}
	for release, want := range map[string]string{"3.20": confirmed, "3.21": notAffected, "": suspected} {
		c.Release = release
		if j, _ := judge(c, statements, nil, nil, noReview); j.Verdict != want {
			t.Errorf("release %q is %s %s, want %s", release, j.Verdict, j.Reason, want)
		}
	}
	c.Release = "3.18"
	if j, ok := judge(c, statements, nil, nil, noReview); ok {
		t.Errorf("an unlisted release became %s", j.Verdict)
	}
}

func TestUrgency(t *testing.T) {
	statements := []statement{says(1, below("1.5"))}
	for base, want := range map[float64]string{6.9: "watch", 7.0: "daily", 8.9: "daily", 9.0: "immediate"} {
		scores := []score{{Document: 1, Revision: 10, ID: 1, CVSS: "3.1", Base: base, Packages: true}}
		if j, _ := judge(ledger("1.4"), statements, scores, nil, noReview); j.Urgency != want || *j.Score != base {
			t.Errorf("%.1f is %s, want %s", base, j.Urgency, want)
		}
		if j, _ := judge(ledger("1.5"), statements, scores, nil, noReview); j.Urgency != "none" || j.Score != nil {
			t.Errorf("%.1f gives a safe version %s", base, j.Urgency)
		}
	}
	if j, _ := judge(ledger("1.4"), statements, nil, nil, noReview); j.Urgency != "watch" || j.Score != nil {
		t.Errorf("no score is %s", j.Urgency)
	}
	if j, _ := judge(ledger("1.4"), statements, nil, []int64{7}, noReview); j.Urgency != "immediate" || !j.KEV || j.Score != nil {
		t.Errorf("KEV without a score is %s", j.Urgency)
	}
	if j, _ := judge(ledger(""), statements, nil, []int64{7}, noReview); j.Verdict != suspected || j.Urgency != "none" || !j.KEV {
		t.Errorf("KEV proves an exact match: %s %s", j.Verdict, j.Urgency)
	}
	unlisted := []statement{with(says(1, below("1.5")), func(s *statement) { s.Otherwise = coordinate.Unknown })}
	critical := []score{{Document: 1, Revision: 10, ID: 1, CVSS: "3.1", Base: 9.8, Packages: true}}
	if j, ok := judge(ledger("1.6"), unlisted, critical, []int64{7}, noReview); !ok || j.Verdict != undetermined || j.Reason != "unlisted_version" || j.Urgency != "none" || !j.KEV || j.Score == nil || *j.Score != 9.8 {
		t.Errorf("unlisted with CVSS 9.8 + KEV gave %+v ok=%v", j, ok)
	}
}

func TestHighestApplicableScore(t *testing.T) {
	statements := []statement{says(1, below("1.5")), says(2, below("1.6"))}
	scores := []score{
		{Document: 1, Revision: 10, ID: 1, CVSS: "3.1", Base: 7.5, Packages: true},
		{Document: 2, Revision: 20, ID: 2, CVSS: "4.0", Base: 8.2, Packages: true},
		{Document: 2, Revision: 20, ID: 3, CVSS: "3.1", Base: 9.8, Key: "maven/org.example/other", Packages: true},
		{Document: 3, Revision: 30, ID: 4, CVSS: "3.1", Base: 9.9, Packages: true},
		{Document: 4, Revision: 40, ID: 5, CVSS: "2.0", Base: 10},
	}
	j, _ := judge(ledger("1.4"), statements, scores, nil, noReview)
	if *j.Score != 8.2 {
		t.Errorf("score %.1f, want the highest one about this package", *j.Score)
	}
	if j, _ = judge(ledger("1.4"), statements, scores[4:], nil, noReview); *j.Score != 10 {
		t.Errorf("CVSS 2 alone gives %.1f", *j.Score)
	}
	// A general score of the vulnerability counts, unless its document excludes the version.
	scores = []score{{Document: 5, Revision: 50, ID: 6, CVSS: "3.1", Base: 9.1}}
	if j, _ = judge(ledger("1.4"), statements, scores, nil, noReview); j.Urgency != "immediate" {
		t.Errorf("general score gives %s", j.Urgency)
	}
}

func TestSharedOriginCountsOnce(t *testing.T) {
	const github = "https://github.com/example/ledger/security/advisories/GHSA-2222-3333-4444"
	from := func(document int64, fixed, url string, origins ...string) statement {
		return with(says(document, below(fixed)), func(s *statement) { s.URL, s.Origins = url, origins })
	}
	osv, cve := "https://osv.dev/vulnerability/GHSA-2222-3333-4444", "https://www.cve.org/CVERecord?id=CVE-2026-0001"
	nvd := "https://nvd.nist.gov/vuln/detail/CVE-2026-0001"
	for name, c := range map[string]struct {
		statements []statement
		reason     string
		speaks     int64 // The document of the first evidence.
		relays     int
	}{
		"self citations alone do not win":    {[]statement{from(1, "1.5", cve, github), from(2, "1.5", nvd, nvd, nvd, github)}, "version_in_range", 1, 1},
		"normalized original wins":           {[]statement{from(1, "1.5", cve, github+"/"), from(2, "1.5", "https://vendor.example/ghsa-2222-3333-4444", osv)}, "version_in_range", 2, 1},
		"anonymous sources stay independent": {[]statement{from(1, "1.5", ""), from(2, "1.3", "")}, "source_conflict", 1, 0},
		"affected speaks":                    {[]statement{from(1, "1.3", cve, github), from(2, "1.5", nvd, github)}, "version_in_range", 2, 1},
		"original is safe":                   {[]statement{from(1, "1.3", osv), from(2, "1.5", cve, github)}, "version_in_range", 2, 1},
		"original goes first":                {[]statement{from(1, "1.5", cve, github), from(2, "1.5", osv)}, "version_in_range", 2, 1},
		"trusted goes first":                 {[]statement{with(from(1, "1.5", nvd, github), func(s *statement) { s.Trust = "B" }), from(2, "1.5", cve, github)}, "version_in_range", 2, 1},
		"unknown is not safe":                {[]statement{from(1, "1.3", cve, github), with(from(2, "1.2", nvd, github), func(s *statement) { s.Spans[0].Before = "?" })}, "incomparable_version", 2, 1},
		"independent":                        {[]statement{from(1, "1.3", cve, github), from(2, "1.5", nvd, "https://vendor.example/a")}, "source_conflict", 1, 0},
		"no origin":                          {[]statement{from(1, "1.3", cve), from(2, "1.5", nvd)}, "source_conflict", 1, 0},
		"linked by a third one":              {[]statement{from(1, "1.5", cve, github), from(2, "1.5", osv+"5", github, "https://vendor.example/a"), from(3, "1.3", nvd, "https://vendor.example/a")}, "source_conflict", 1, 1},
	} {
		j, _ := judge(ledger("1.4"), c.statements, nil, nil, noReview)
		relays := 0
		for _, e := range j.Evidence {
			if e.Role == "relay" {
				relays++
			}
		}
		if j.Reason != c.reason || j.Evidence[0].Document != c.speaks || relays != c.relays {
			t.Errorf("%s: %s with %+v", name, j.Reason, j.Evidence)
		}
		slices.Reverse(c.statements)
		if again, _ := judge(ledger("1.4"), c.statements, nil, nil, noReview); !bytes.Equal(j.Digest, again.Digest) {
			t.Errorf("%s: the order matters", name)
		}
	}
}

// S07: two sources quote one vendor advisory, and a higher score covers another package.
func TestSharedOriginAndForeignScore(t *testing.T) {
	quote := func(s *statement) { s.Origins = []string{"https://vendor.example/a"} }
	statements := []statement{with(says(1, below("1.5")), quote), with(says(2, below("1.5")), func(s *statement) { quote(s); s.Trust = "B" })}
	scores := []score{{Document: 1, Revision: 10, ID: 1, CVSS: "3.1", Base: 7, Packages: true}, {Document: 2, Revision: 20, ID: 2, CVSS: "3.1", Base: 7, Packages: true},
		{Document: 2, Revision: 20, ID: 3, CVSS: "3.1", Base: 9.9, Key: "maven/org.example/other", Packages: true}}
	j, _ := judge(ledger("1.4"), statements, scores, nil, noReview)
	if j.Verdict != confirmed || j.Urgency != "daily" || len(j.Evidence) != 3 {
		t.Errorf("%s %s with %+v", j.Verdict, j.Urgency, j.Evidence)
	}
}

func TestOrderDoesNotMatter(t *testing.T) {
	statements := []statement{says(1, below("1.5")), says(2, below("1.3")), says(2, below("1.2")), says(3, below("1.6")),
		with(says(3, below("1.7")), func(s *statement) { s.Conditional = true })}
	scores := []score{{Document: 1, Revision: 10, ID: 1, CVSS: "3.1", Base: 7.5}, {Document: 3, Revision: 30, ID: 2, CVSS: "3.1", Base: 7.5}}
	first, _ := judge(ledger("1.4"), statements, scores, nil, noReview)
	for range 50 {
		rand.Shuffle(len(statements), func(a, b int) { statements[a], statements[b] = statements[b], statements[a] })
		rand.Shuffle(len(scores), func(a, b int) { scores[a], scores[b] = scores[b], scores[a] })
		if again, _ := judge(ledger("1.4"), statements, scores, nil, noReview); !bytes.Equal(first.Digest, again.Digest) || !bytes.Equal(first.Basis, again.Basis) {
			t.Fatalf("order changed %+v to %+v", first, again)
		}
	}
	mixed := []statement{
		with(says(1, below("1.5")), func(s *statement) { s.Otherwise = coordinate.Unknown }),
		with(says(2, below("1.5")), func(s *statement) { s.Release = "3.20" }),
	}
	base, _ := judge(ledger("1.6"), mixed, nil, nil, noReview)
	if base.Verdict != suspected || base.Reason != "missing_release" {
		t.Fatalf("mixed unlisted + missing_release gave %s %s", base.Verdict, base.Reason)
	}
	slices.Reverse(mixed)
	if rev, _ := judge(ledger("1.6"), mixed, nil, nil, noReview); !bytes.Equal(base.Digest, rev.Digest) || !bytes.Equal(base.Basis, rev.Basis) {
		t.Fatalf("mixed unknown order changed %+v to %+v", base, rev)
	}
}

func TestReviewLastsUntilApplicabilityChanges(t *testing.T) {
	conflict := []statement{says(1, below("1.5")), says(2, below("1.3"))}
	open, _ := judge(ledger("1.4"), conflict, nil, nil, noReview)
	answer := func(conclusion string) func([]byte) (int64, string) {
		return func(basis []byte) (int64, string) {
			if bytes.Equal(basis, open.Basis) {
				return 9, conclusion
			}
			return 0, ""
		}
	}
	scores := []score{{Document: 1, Revision: 11, ID: 1, CVSS: "3.1", Base: 9.8}}
	if j, _ := judge(ledger("1.4"), conflict, scores, nil, answer(confirmed)); j.Verdict != confirmed || j.Reason != "reviewed" || j.Urgency != "immediate" || j.Disputed {
		t.Errorf("a new score dropped the review: %+v", j)
	}
	if j, _ := judge(ledger("1.4"), conflict, scores, nil, answer(notAffected)); j.Verdict != notAffected || j.Urgency != "none" || j.Score != nil {
		t.Errorf("review did not exclude: %+v", j)
	}
	conflict[1].Spans = below("1.2")
	if j, _ := judge(ledger("1.4"), conflict, scores, nil, answer(notAffected)); j.Verdict != suspected {
		t.Errorf("an outdated review still applies: %+v", j)
	}
}

func BenchmarkWithoutRelays(b *testing.B) {
	for _, n := range []int{1, 4, 64, 256} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			input := make([]opinion, n)
			for i := range input {
				id := strconv.Itoa(i)
				input[i] = opinion{statement: statement{Document: int64(i + 1), URL: "https://example.org/" + id, Origins: []string{"https://vendor.example/" + id}}, role: "affected"}
			}
			b.ReportAllocs()
			for b.Loop() {
				if len(withoutRelays(input)) != n {
					b.Fatal("lost independent advisory")
				}
			}
		})
	}
}
