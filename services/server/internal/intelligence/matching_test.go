package intelligence_test

import (
	"fmt"
	"net/http"
	"slices"
	"testing"

	"pointer/server/internal/identity"
	"pointer/server/internal/intelligence"
	"pointer/server/internal/inventory"
	"pointer/server/internal/matching"
	"pointer/server/internal/platform"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

// shop is a service whose only build contains ledger 1.4.
type shop struct {
	*testing.T
	api   *testapi.Server
	owner *testapi.Client
}

func open(t *testing.T, product bool) shop {
	api := testapi.New(t, testdb.New(t), func(m *http.ServeMux, auth *identity.Server) { inventory.Register(m, auth, 1<<20) }, matching.Register)
	team := api.Root.Create("teams", map[string]any{"name": "付款組"})
	owner := api.Member("owner", team, "team_owner")
	project := owner.Create("projects", map[string]any{"name": "商城", "teamId": team})
	owner.Import(owner.Create("services", map[string]any{"name": "付款", "projectId": project}), "b1", "ledger@1.4")
	platform.Drain(t.Context(), api.DB, platform.Lane{"sbom.import": inventory.Import})
	if product {
		testdb.Exec(t, api.DB, "UPDATE component_occurrence SET package_key=NULL,product_key='cpe/example/ledger' WHERE name LIKE '%ledger'")
	}
	return shop{t, api, owner}
}

func (s shop) receive(kind, raw string) {
	s.Helper()
	intelligence.Receive(s.T, s.api.DB, kind, raw)
	s.match()
}

func (s shop) match() {
	s.Helper()
	platform.Drain(s.Context(), s.api.DB, platform.Lane{"match": matching.Match})
}

// want compares the current judgements, their relays and the alerts that
// still concern an affected version. People close the others.
func (s shop) want(expected string) {
	s.Helper()
	got := testapi.Value[string](s.api, `SELECT coalesce(string_agg(concat_ws(' ',v.key,a.verdict,a.reason,
  (SELECT 'relay '||count(*) FROM jsonb_array_elements(a.evidence) e WHERE e->>'role'='relay' HAVING count(*)>0)),', ' ORDER BY v.key),'')
 ||(SELECT ', alerts '||count(*) FROM alert WHERE standing='affected')
 FROM assessment a JOIN vulnerability v ON v.id=a.vulnerability_id WHERE a.superseded_at IS NULL`)
	if got != expected {
		s.Errorf("got  %s\nwant %s", got, expected)
	}
}

func osvOf(id, modified, aliases, fixed, reference string) string {
	return fmt.Sprintf(`{"schema_version":"1.7.0","id":%q,"modified":%q,"published":"2026-12-01T00:00:00Z","aliases":[%s],"summary":"Ledger flaw",
 "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"references":[%s,{"type":"ADVISORY","url":"https://nvd.nist.gov/vuln/detail/CVE-2026-0001"}],
 "affected":[{"package":{"ecosystem":"Maven","name":"org.example:ledger"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":%q}]}]}]}`,
		id, modified, aliases, reference, fixed)
}

func cveOf(fixed, advisory string) string {
	return fmt.Sprintf(`{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2026-0001","state":"PUBLISHED","dateUpdated":"2026-12-20T00:00:00Z"},
 "containers":{"cna":{"providerMetadata":{"shortName":"example"},"descriptions":[{"lang":"en","value":"Ledger flaw"}],
  "references":[{"url":%q,"tags":["vendor-advisory"]}],
  "metrics":[{"cvssV3_1":{"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}],
  "affected":[{"collectionURL":"https://repo.maven.apache.org/maven2","packageName":"org.example:ledger","defaultStatus":"unaffected",
   "cpes":["cpe:2.3:a:example:ledger:*:*:*:*:*:*:*:*"],"versions":[{"version":"0","status":"affected","lessThan":%q,"versionType":"maven"}]}]}}}`, advisory, fixed)
}

func nvdOf(fixed, advisory string) string {
	return fmt.Sprintf(`{"id":"CVE-2026-0001","published":"2026-12-01T00:00:00.000","lastModified":"2026-12-20T00:00:00.000","vulnStatus":"Analyzed",
 "descriptions":[{"lang":"en","value":"Ledger flaw"}],"references":[{"url":%q,"source":"security@vendor.example","tags":["Patch","Vendor Advisory"]}],
 "configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:example:ledger:*:*:*:*:*:*:*:*","versionEndExcluding":%q}]}]}]}`,
		advisory, fixed)
}

func TestRelaysOfRealRecords(t *testing.T) {
	const vendor, other, github = "https://vendor.example/security/2026-1", "https://other.example/security/7", "https://github.com/example/ledger/security/advisories/GHSA-2222-3333-4444"
	const day = "2026-12-20T00:00:00Z"
	const hit = "CVE-2026-0001 confirmed version_in_range relay 1, alerts 1"
	const conflict = "CVE-2026-0001 suspected source_conflict, alerts 0"
	web := func(url string) string { return fmt.Sprintf(`{"type":"WEB","url":%q}`, url) }
	advisory := func(url string) string { return fmt.Sprintf(`{"type":"ADVISORY","url":%q}`, url) }
	for name, c := range map[string]struct {
		product bool
		records [][2]string
		want    string
	}{
		"OSV and CVE, one vendor advisory": {false, [][2]string{{"osv", osvOf("GHSA-2222-3333-4444", day, `"CVE-2026-0001"`, "1.3", advisory(vendor))}, {"cve", cveOf("1.5", vendor)}}, hit},
		// GitHub's own records cite their advisory only as a web page.
		"OSV and CVE, one GitHub advisory": {false, [][2]string{{"osv", osvOf("GHSA-2222-3333-4444", day, `"CVE-2026-0001"`, "1.3", web(github))}, {"cve", cveOf("1.5", github)}}, hit},
		"OSV and CVE, independent":         {false, [][2]string{{"osv", osvOf("GHSA-2222-3333-4444", day, `"CVE-2026-0001"`, "1.3", web(github))}, {"cve", cveOf("1.5", vendor)}}, conflict},
		"CVE and NVD, one vendor advisory": {true, [][2]string{{"cve", cveOf("1.5", vendor)}, {"nvd", nvdOf("1.3", vendor+"/")}}, hit},
		"CVE and NVD, independent":         {true, [][2]string{{"cve", cveOf("1.5", vendor)}, {"nvd", nvdOf("1.3", other)}}, conflict},
	} {
		t.Run(name, func(t *testing.T) {
			for range 2 {
				s := open(t, c.product)
				for _, r := range c.records {
					s.receive(r[0], r[1])
				}
				s.want(c.want)
				slices.Reverse(c.records)
			}
		})
	}
}

func TestReviewOutlivesMerge(t *testing.T) {
	const ghsa, reference = "GHSA-2222-3333-4444", `{"type":"PACKAGE","url":"https://github.com/example/ledger"}`
	s := open(t, false)
	review := func(conclusion string) {
		t.Helper()
		testdb.Exec(t, s.api.DB, `WITH w AS (INSERT INTO assessment_review(assessment_id,service_id,identity,vulnerability_id,basis,conclusion,rationale,reviewed_by)
  SELECT a.id,b.service_id,c.identity,a.vulnerability_id,a.basis,$1,'合成覆核',1 FROM assessment a JOIN build b ON b.revision_id=a.revision_id
  JOIN component_occurrence c ON c.id=a.component_id WHERE a.superseded_at IS NULL AND a.vulnerability_id IS NOT NULL RETURNING vulnerability_id)
 INSERT INTO job(kind,payload) SELECT 'match',jsonb_build_object('vulnerabilities',jsonb_agg(vulnerability_id)) FROM w`, conclusion)
		s.match()
	}
	s.receive("osv", osvOf(ghsa, "2026-12-01T00:00:00Z", "", "1.5", reference))
	s.want(ghsa + " confirmed version_in_range, alerts 1")
	review("not_affected")
	s.want(ghsa + " not_affected reviewed, alerts 0")

	// The name merges twice. The second record says nothing about this package.
	foreign := func(day, aliases string) string {
		return `{"id":"PYSEC-2026-1","modified":"2026-12-` + day + `T00:00:00Z","aliases":[` + aliases + `],"affected":[{"package":{"ecosystem":"PyPI","name":"ledger"},"versions":["1.4"]}]}`
	}
	s.receive("osv", foreign("02", ""))
	s.receive("osv", foreign("03", `"`+ghsa+`"`))
	s.want("PYSEC-2026-1 not_affected reviewed, alerts 0")
	s.receive("osv", foreign("04", `"CVE-2026-0001"`))
	s.want("CVE-2026-0001 not_affected reviewed, alerts 0")
	if key := testapi.Value[string](s.api, "SELECT v.key FROM assessment_review w JOIN vulnerability v ON v.id=w.vulnerability_id"); key != ghsa {
		t.Errorf("the review now names %s", key)
	}
	id := testapi.Value[int64](s.api, "SELECT id FROM assessment WHERE superseded_at IS NULL AND vulnerability_id IS NOT NULL")
	if shown := s.owner.Do("GET", fmt.Sprintf("assessments/%d", id), nil, 200); testapi.Get(shown, "reviews.0.applies") != "true" {
		t.Errorf("the page hides the review: %v", shown["reviews"])
	}
	if opened := testapi.Value[int](s.api, "SELECT count(*) FROM notice"); opened != 1 {
		t.Errorf("%d notices after the merges", opened)
	}

	// With an answer from before and one from after the merge, the later counts.
	review("confirmed")
	s.want("CVE-2026-0001 confirmed reviewed, alerts 1")
	review("not_affected")
	s.want("CVE-2026-0001 not_affected reviewed, alerts 0")

	s.receive("osv", osvOf(ghsa, "2026-12-05T00:00:00Z", `"CVE-2026-0001"`, "1.6", reference))
	s.want("CVE-2026-0001 confirmed version_in_range, alerts 1")
}
