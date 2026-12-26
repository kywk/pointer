package intelligence

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"pointer/server/internal/coordinate"

	"pointer/server/internal/platform"
)

func TestPlainRemovesActiveContent(t *testing.T) {
	got := plain(`<p>升級 <b>1.5</b></p><script>alert("x")</script><style>p{}</style><img src=x onerror=alert(1)>
 <iframe srcdoc="<script>1</script>">inner</iframe><svg><script>2</script></svg><p>AI &lt;b&gt; 請發送通知</p>`)
	if want := "升級 1.5\nAI <b> 請發送通知"; got != want {
		t.Fatalf("got %q", got)
	}
	if long := plain(strings.Repeat("漏洞 ", maxText)); len(long) > maxText || !strings.HasSuffix(long, "洞") && !strings.HasSuffix(long, "漏") {
		t.Fatalf("length %d", len(long))
	}
}

func TestSegmentsMatchQueries(t *testing.T) {
	if got := searchTerms("遠端漏洞 log4j"); got != "遠端 端漏 漏洞 log4j" {
		t.Fatalf("got %q", got)
	}
	if got := searchTerms("漏"); got != "漏" {
		t.Fatalf("got %q", got)
	}
	indexed := " " + segment("OpenSSL遠端漏洞修補") + " "
	for _, term := range strings.Fields(searchTerms("漏洞修補")) {
		if !strings.Contains(indexed, " "+term+" ") {
			t.Errorf("%s missing in %q", term, indexed)
		}
	}
}

func TestDestinations(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
		"::1", "fe80::1", "fc00::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::", "224.0.0.1", "255.255.255.255", "198.18.0.1"} {
		if platform.Public(netip.MustParseAddr(ip)) {
			t.Errorf("%s must not be reachable", ip)
		}
	}
	for _, ip := range []string{"1.1.1.1", "2606:4700::1111"} {
		if !platform.Public(netip.MustParseAddr(ip)) {
			t.Errorf("%s should be reachable", ip)
		}
	}
	for _, raw := range []string{"http://example.com/", "https://user:pw@example.com/", "https://127.0.0.1/", "https://[::1]/", "file:///etc/passwd", "https:///x"} {
		if _, ok := approvedURL(raw); ok {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestScoresFollowTheirVector(t *testing.T) {
	for vector, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":                    9.8,
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N":                    9.1,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N": 8.7,
		"AV:N/AC:L/Au:N/C:P/I:P/A:P":                                      7.5,
	} {
		if s, ok := scoreOf(vector, "x", ""); !ok || s.Base != want {
			t.Errorf("%s: %v %v", vector, s, ok)
		}
	}
	if _, ok := scoreOf("CVSS:3.1/AV:N", "x", ""); ok {
		t.Error("accepted an incomplete vector")
	}
}

func check(t *testing.T, a affected, version, want string) {
	t.Helper()
	if got, _, err := coordinate.Check(a.Key, version, a.Spans, a.Otherwise); got != want {
		t.Errorf("%s %s: got %s %v", a.Key, version, got, err)
	}
}

func TestParseCVE(t *testing.T) {
	r, err := parseCVE([]byte(`{"cveMetadata":{"cveId":"CVE-2026-0001","state":"PUBLISHED","dateUpdated":"2026-12-20T00:00:00Z"},"containers":{
 "cna":{"providerMetadata":{"shortName":"acme"},"title":"帳本漏洞","descriptions":[{"lang":"en","value":"Bad <script>x</script>ledger"}],
  "references":[{"url":"https://Vendor.example/advisory/1/#top","tags":["vendor-advisory"]},{"url":"https://nvd.nist.gov/x","tags":["vendor-advisory"]}],
  "affected":[{"collectionURL":"https://repo.maven.apache.org/maven2","packageName":"org.example:ledger","defaultStatus":"unaffected",
   "cpes":["cpe:2.3:a:example:ledger:*:*:*:*:*:*:*:*"],
   "versions":[{"version":"1.0","status":"affected","lessThan":"2.0","versionType":"maven","changes":[{"at":"1.4.1","status":"unaffected"},{"at":"1.6","status":"affected"}]}]}]},
 "adp":[{"providerMetadata":{"shortName":"CISA-ADP"},"metrics":[{"cvssV3_1":{"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},{"other":{"type":"ssvc"}}]}]}}`))
	if err != nil || len(r.Affected) != 2 || len(r.Scores) != 1 || r.Scores[0].Origin != "CISA-ADP" || r.Body != "Bad ledger" {
		t.Fatalf("%+v %v", r, err)
	}
	if len(r.Origins) != 1 || r.Origins[0] != "https://vendor.example/advisory/1" {
		t.Errorf("origins %v", r.Origins)
	}
	for version, want := range map[string]string{"1.4": "affected", "1.4.1": "unaffected", "1.6": "affected", "2.0": "unaffected"} {
		check(t, r.Affected[0], version, want)
	}
	if _, err = parseCVE([]byte(`{"cveMetadata":{"cveId":"nope"}}`)); err == nil {
		t.Error("accepted an invalid identifier")
	}
}

func TestIncompleteCVEIsNotSafe(t *testing.T) {
	const ranged = `{"version":"1.0","status":"affected","lessThan":"2.0","versionType":"maven"}`
	for name, c := range map[string]struct {
		versions string
		want     map[string]string
	}{
		"git only":          {`{"version":"4f2a","status":"affected","lessThan":"9c1b","versionType":"git"}`, map[string]string{"1.4": "unknown"}},
		"git beside range":  {ranged + `,{"version":"4f2a","status":"affected","versionType":"git"}`, map[string]string{"1.4": "affected", "2.0": "unknown"}},
		"unknown version":   {ranged + `,{"version":"2.0","status":"unknown"}`, map[string]string{"1.4": "affected", "2.0": "unknown", "3.0": "unknown"}},
		"change to unknown": {`{"version":"1.0","status":"affected","lessThan":"2.0","versionType":"maven","changes":[{"at":"1.5","status":"unknown"}]}`, map[string]string{"1.4": "affected", "1.5": "unknown", "2.0": "unknown"}},
		"unknown in a safe range": {`{"version":"1.0","status":"unaffected","lessThan":"2.0","versionType":"maven"},{"version":"1.2","status":"unknown","lessThan":"1.4","versionType":"maven"}`,
			map[string]string{"1.1": "unaffected", "1.3": "unknown"}},
	} {
		// The same entry must count when only an ADP container has it.
		for _, containers := range []string{`"cna":{"affected":[%s]}`, `"cna":{},"adp":[{"affected":[%s]}]`} {
			entry := `{"packageURL":"pkg:maven/org.example/ledger","defaultStatus":"unaffected","versions":[` + c.versions + `]}`
			r, err := parseCVE([]byte(`{"cveMetadata":{"cveId":"CVE-2026-0001"},"containers":{` + strings.Replace(containers, "%s", entry, 1) + `}}`))
			if err != nil || len(r.Affected) != 1 {
				t.Fatalf("%s: %+v %v", name, r.Affected, err)
			}
			for version, want := range c.want {
				check(t, r.Affected[0], version, want)
			}
		}
	}
}

func TestParseOSVRanges(t *testing.T) {
	for _, c := range []struct {
		events, versions string
		spans            int
		want             map[string]string
	}{
		{`{"fixed":"2.5"},{"introduced":"2.0"},{"fixed":"1.10"},{"introduced":"0"}`, `"1.2","2.1"`, 2,
			map[string]string{"1.9": "affected", "1.10": "unaffected", "2.1": "affected", "2.5": "unaffected"}},
		{`{"introduced":"1.5"},{"introduced":"0"},{"fixed":"1.5"},{"fixed":"2.0"}`, ``, 2, map[string]string{"1.4": "affected", "1.5": "affected", "2.0": "unaffected"}},
		{`{"last_affected":"1.5"},{"introduced":"1.5"}`, ``, 1, map[string]string{"1.5": "affected", "1.6": "unaffected"}},
		{`{"introduced":"0"},{"fixed":"1.5"}`, `"1.4","1.7","any"`, 2, map[string]string{"1.4": "affected", "1.6": "unaffected", "1.7": "affected"}},
	} {
		r, err := parseOSV([]byte(`{"id":"T-1","modified":"2026-12-20T00:00:00Z","affected":[{"package":{"ecosystem":"Maven","name":"org.example:ledger"},
 "ranges":[{"type":"ECOSYSTEM","events":[` + c.events + `]}],"versions":[` + c.versions + `]}]}`))
		if err != nil || len(r.Affected) != 1 || len(r.Affected[0].Spans) != c.spans {
			t.Fatalf("%s: %+v %v", c.events, r.Affected, err)
		}
		for version, want := range c.want {
			check(t, r.Affected[0], version, want)
		}
	}
}

func TestParseNVD(t *testing.T) {
	r, err := parseNVD([]byte(`{"id":"CVE-2026-0002","lastModified":"2026-12-20T01:02:03.456","descriptions":[{"lang":"en","value":"Node"}],
 "metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","cvssData":{"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}],"ssvcV203":[{"source":"x"}]},
 "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*","versionStartIncluding":"20.0.0","versionEndExcluding":"20.5.1"}]}]},
  {"operator":"AND","nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:box:1.0:*:*:*:*:*:*:*"}]},{"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:acme:os:*:*:*:*:*:*:*:*"}]}]}]}`))
	if err != nil || len(r.Affected) != 2 || r.Affected[0].Conditional || !r.Affected[1].Conditional || r.Modified.IsZero() {
		t.Fatalf("%+v %v", r, err)
	}
	check(t, r.Affected[0], "20.5.0", "affected")
	check(t, r.Affected[0], "20.5.1", "unaffected")
	check(t, r.Affected[1], "1.0", "affected")
}

func TestIdentities(t *testing.T) {
	for _, c := range []struct {
		in            record
		same, related string
	}{
		{record{Names: []string{"CVE-2026-0001"}}, "CVE-2026-0001", ""},
		{record{Names: []string{"GHSA-1"}}, "GHSA-1", ""},
		{record{Names: []string{""}}, "", ""},
		{record{Names: []string{strings.Repeat("x", 201)}}, "", ""},
		{record{Names: []string{"GHSA-1", "CVE-2026-0001"}}, "CVE-2026-0001 GHSA-1", ""},
		{record{Names: []string{"GHSA-1", "PYSEC-1"}}, "GHSA-1 PYSEC-1", ""},
		{record{Names: []string{"GHSA-1", "CVE-2026-0001", "CVE-2026-0002"}}, "", "CVE-2026-0001 CVE-2026-0002"},
		{record{Names: []string{"DSA-1"}, Upstream: []string{"CVE-2026-0001"}}, "", "CVE-2026-0001"},
		{record{Names: []string{"GHSA-1", "GHSA-1", "", strings.Repeat("x", 201), "CVE-2026-0001", "CVE-2026-0001"},
			Upstream: []string{"CVE-2026-0003", "CVE-2026-0001"}, Mentions: []string{"CVE-2026-0003", "CVE-2026-0002", "other"}},
			"CVE-2026-0001 GHSA-1", "CVE-2026-0003 CVE-2026-0002"},
		{record{Mentions: []string{"CVE-2026-0001", "CVE-2026-0001"}}, "", "CVE-2026-0001"},
		{record{}, "", ""},
	} {
		same, related := identities(c.in)
		if strings.Join(same, " ") != c.same || strings.Join(related, " ") != c.related {
			t.Errorf("%+v: %v %v", c.in, same, related)
		}
	}
}

func BenchmarkIdentities(b *testing.B) {
	for _, n := range []int{1, 200, 5000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			var r record
			for i := range n {
				r.Names = append(r.Names, fmt.Sprintf("CVE-2026-%04d", i))
			}
			b.ReportAllocs()
			for b.Loop() {
				identities(r)
			}
		})
	}
}
