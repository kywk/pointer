package overview_test

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
	"time"

	"pointer/server/internal/alerts"
	"pointer/server/internal/deployment"
	"pointer/server/internal/identity"
	"pointer/server/internal/intelligence"
	"pointer/server/internal/inventory"
	"pointer/server/internal/matching"
	"pointer/server/internal/overview"
	"pointer/server/internal/platform"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

type company struct {
	*testing.T
	api *testapi.Server
}

func (c *company) work() {
	c.Helper()
	platform.Drain(c.Context(), c.api.DB, platform.Lane{"sbom.import": inventory.Import, "match": matching.Match})
	if failed := testapi.Value[int](c.api, "SELECT count(*) FROM job WHERE state='failed'"); failed != 0 {
		c.Fatalf("%d jobs failed", failed)
	}
}

func (c *company) publish(d testapi.Document) {
	c.Helper()
	c.api.Publish(d)
	c.work()
}

// build imports an application with direct dependencies such as "ledger@1.4".
func (c *company) build(who *testapi.Client, service int64, name string, components ...string) {
	c.Helper()
	var parts, refs, edges []string
	for _, each := range components {
		component, version, _ := strings.Cut(each, "@")
		parts = append(parts, fmt.Sprintf(`{"bom-ref":%q,"type":"library","group":"org.example","name":%q,"version":%q,"purl":"pkg:maven/org.example/%s"}`, component, component, version, each))
		refs = append(refs, fmt.Sprintf("%q", component))
		edges = append(edges, fmt.Sprintf(`{"ref":%q}`, component))
	}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	form.WriteField("buildId", name)
	form.WriteField("version", name)
	part, _ := form.CreateFormFile("file", "bom.json")
	fmt.Fprintf(part, `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"bom-ref":"app","type":"application","name":%q}},"components":[%s],"dependencies":[{"ref":"app","dependsOn":[%s]},%s]}`,
		name, strings.Join(parts, ","), strings.Join(refs, ","), strings.Join(edges, ","))
	form.Close()
	who.Do("POST", fmt.Sprintf("services/%d/sboms", service), testapi.Upload{Type: form.FormDataContentType(), Body: body.Bytes()}, 202, "Idempotency-Key", rand.Text())
	c.work()
}

func (c *company) is(value any, expected map[string]string) {
	c.Helper()
	for path, want := range expected {
		if got := testapi.Get(value, path); got != want {
			c.Errorf("%s is %s, want %s", path, got, want)
		}
	}
}

func TestHome(t *testing.T) {
	api := testapi.New(t, testdb.New(t), func(m *http.ServeMux, auth *identity.Server) {
		inventory.Register(m, auth, 1<<20)
		matching.Register(m, auth)
		deployment.Register(m, auth, []string{"production"})
		alerts.Register(m, auth)
		intelligence.Register(m, auth)
		overview.Register(m, auth)
	})
	c := &company{T: t, api: api}
	pay, ship := api.Root.Create("teams", map[string]any{"name": "付款組"}), api.Root.Create("teams", map[string]any{"name": "物流組"})
	owner, reader, shipping := api.Member("owner", pay, "team_owner"), api.Member("reader", pay, "viewer"), api.Member("shipping", ship, "team_owner")
	newcomer, security := api.Account("newcomer", nil), api.Account("security", map[string]any{"roles": []string{"security_admin"}})

	// Public intelligence alone already fills the page.
	c.publish(testapi.Document{Source: "nvd", ID: "CVE-2026-0001", Title: "Critical flaw in Gateway", Score: 9.8})
	c.publish(testapi.Document{Source: "blog", Trust: "C", Kind: "article", ID: "a1", Title: "Gateway flaw explained", CVEs: []string{"CVE-2026-0001"}})
	c.publish(testapi.Document{Source: "blog", Trust: "C", Kind: "article", ID: "a2", Title: "New zero-day without a number"})
	testdb.Exec(t, api.DB, "UPDATE source SET enabled=true,active_since=now()-interval '3 days',last_success=now()-interval '2 days',failures=2 WHERE name='nvd'")
	empty := map[string]string{"role": "team", "inventory.assessed": "false", "inventory.services": "0", "alerts.immediate": "0", "news.kind": "major", "news.vulnerabilities.0.key": "CVE-2026-0001",
		"news.articles.0.title": "Gateway flaw explained", "news.articles.1": "missing", "unconfirmed.total": "1", "unconfirmed.items.0.title": "New zero-day without a number",
		"sources.overdue.0.name": "nvd", "sources.overdue.0.failures": "2", "upgrades.total": "0", "teams": "<nil>", "expiring": "<nil>"}
	c.is(newcomer.Do("GET", "overview", nil, 200), empty)
	home := security.Do("GET", "overview", nil, 200)
	c.is(home, map[string]string{"role": "security", "inventory.assessed": "false", "teams.0": "missing", "expiring.total": "0", "upgrades": "<nil>", "progress": "<nil>", "news.kind": "major"})

	services := map[string]int64{}
	for name, who := range map[string]*testapi.Client{"付款": owner, "物流": shipping} {
		team := map[string]int64{"付款": pay, "物流": ship}[name]
		services[name] = who.Create("services", map[string]any{"name": name, "projectId": who.Create("projects", map[string]any{"name": name, "teamId": team})})
	}
	c.is(reader.Do("GET", "overview", nil, 200), map[string]string{"inventory.services": "1", "inventory.missing": "1", "inventory.assessed": "false", "inventory.items.0.service.name": "付款", "news.kind": "major"})
	c.build(owner, services["付款"], "p1", "ledger@1.4", "queue@2.0")
	c.build(shipping, services["物流"], "s1", "route@1.0")
	c.publish(testapi.Document{Source: "osv", ID: "CVE-2026-0002", Title: "Ledger flaw", Score: 9.1, Package: "maven/org.example/ledger", Below: "1.10"})
	c.publish(testapi.Document{Source: "osv", ID: "CVE-2026-0003", Title: "Ledger leak", Score: 7.5, Package: "maven/org.example/ledger", Below: "1.9"})
	c.publish(testapi.Document{Source: "osv", ID: "CVE-2026-0004", Title: "Queue flaw", Score: 7.2, Package: "maven/org.example/queue", Below: "2.1"})
	c.publish(testapi.Document{Source: "blog", Trust: "C", Kind: "article", ID: "a3", Title: "Ledger under scrutiny", CVEs: []string{"CVE-2026-0002"}})

	// The payment team starts with its own work.
	home = reader.Do("GET", "overview", nil, 200)
	c.is(home, map[string]string{"alerts.immediate": "1", "alerts.other": "2", "alerts.waiting": "3", "alerts.assigned": "0", "alerts.items.0.vulnerability.key": "CVE-2026-0002", "alerts.items.0.service.name": "付款",
		"news.kind": "related", "news.vulnerabilities.0.key": "CVE-2026-0004", "news.vulnerabilities.3": "missing", "news.articles.0.title": "Ledger under scrutiny", "news.articles.1": "missing",
		"upgrades.total": "2", "upgrades.items.0.name": "org.example/ledger", "upgrades.items.0.version": "1.4", "upgrades.items.0.target": "1.10", "upgrades.items.0.vulnerabilities": "2", "upgrades.items.0.unfixed": "0", "upgrades.items.0.services.0.name": "付款",
		"progress.states.open": "3", "progress.items.0": "missing", "inventory.assessed": "true", "inventory.missing": "0", "inventory.incomplete": "1", "inventory.items.0.build": "p1"})
	// The shipping team sees the same public facts and nothing about payments.
	theirs := shipping.Do("GET", "overview", nil, 200)
	c.is(theirs, map[string]string{"alerts.immediate": "0", "alerts.other": "0", "alerts.items.0": "missing", "upgrades.total": "0", "news.kind": "major", "inventory.services": "1", "unconfirmed.total": "1"})
	if text := fmt.Sprint(theirs); strings.Contains(text, "付款") || strings.Contains(text, "p1") {
		t.Error("the shipping team reads about payments")
	}
	c.is(newcomer.Do("GET", "overview", nil, 200), map[string]string{"inventory.assessed": "false", "alerts.other": "0", "upgrades.total": "0"})

	// Work in progress and accepted risks move out of the list of new alerts.
	act := func(cve, action string) {
		t.Helper()
		id, version := testapi.Value[int64](api, "SELECT a.id FROM alert a JOIN vulnerability v ON v.id=a.vulnerability_id WHERE v.key=$1", cve), 0
		version = testapi.Value[int](api, "SELECT version FROM alert WHERE id=$1", id)
		owner.Do("POST", fmt.Sprintf("alerts/%d/actions", id), map[string]any{"version": version, "action": action}, 200)
	}
	act("CVE-2026-0003", "acknowledge")
	act("CVE-2026-0003", "start")
	testdb.Exec(t, api.DB, "UPDATE alert SET state='accepted',accepted_until=$1,waiting_since=NULL WHERE vulnerability_id=(SELECT id FROM vulnerability WHERE key='CVE-2026-0004')", time.Now().Add(5*24*time.Hour))
	testdb.Exec(t, api.DB, "UPDATE alert SET opened_at=opened_at-interval '8 days' WHERE state='working'")
	c.is(owner.Do("GET", "overview", nil, 200), map[string]string{"alerts.immediate": "1", "alerts.other": "1", "alerts.waiting": "1", "alerts.assigned": "1", "progress.states.working": "1", "progress.states.accepted": "1",
		"progress.items.0.vulnerability.key": "CVE-2026-0003", "progress.items.0.affected.0": "p1", "progress.items.0.exited.0": "missing", "upgrades.total": "1"})
	c.is(security.Do("GET", "overview", nil, 200), map[string]string{"alerts.immediate": "1", "alerts.other": "1", "alerts.waiting": "1", "alerts.items.0.vulnerability.key": "CVE-2026-0002", "alerts.items.1": "missing",
		"teams.0.team.name": "付款組", "teams.0.unfinished": "3", "teams.0.immediate": "1", "teams.0.accepted": "1", "teams.0.before": "1", "teams.1": "missing", "expiring.total": "1", "expiring.items.0.vulnerability.key": "CVE-2026-0004",
		"inventory.services": "2", "inventory.assessed": "true", "news.vulnerabilities.0.key": "CVE-2026-0002"})
}

func TestThreeLayerMetricsPriorityAndHealth(t *testing.T) {
	api := testapi.New(t, testdb.New(t), func(m *http.ServeMux, auth *identity.Server) {
		inventory.Register(m, auth, 1<<20)
		matching.Register(m, auth)
		deployment.Register(m, auth, []string{"production"})
		alerts.Register(m, auth)
		intelligence.Register(m, auth)
		overview.Register(m, auth)
	})
	c := &company{T: t, api: api}
	pay := api.Root.Create("teams", map[string]any{"name": "付款組"})
	ship := api.Root.Create("teams", map[string]any{"name": "物流組"})
	owner := api.Member("owner", pay, "team_owner")
	shipping := api.Member("shipping", ship, "team_owner")
	security := api.Account("security", map[string]any{"roles": []string{"security_admin"}})

	paySvc := owner.Create("services", map[string]any{"name": "付款", "projectId": owner.Create("projects", map[string]any{"name": "商城", "teamId": pay})})
	shipSvc := shipping.Create("services", map[string]any{"name": "物流", "projectId": shipping.Create("projects", map[string]any{"name": "配送", "teamId": ship})})

	// Clean active source so health can reach 'healthy'.
	testdb.Exec(t, api.DB, "UPDATE source SET enabled=true,active_since=now()-interval '1 hour',last_success=now(),failures=0 WHERE name='OSV Maven'")

	c.build(owner, paySvc, "p1", "ledger@1.4", "queue@2.0", "cache@1.0", "tiny@1.0")
	c.build(shipping, shipSvc, "s1", "route@1.0")

	c.publish(testapi.Document{Source: "osv", ID: "CVE-2026-1001", Title: "Critical not_used", Score: 9.8, Package: "maven/org.example/ledger", Below: "1.5"})
	c.publish(testapi.Document{Source: "osv", ID: "CVE-2026-1002", Title: "Critical used", Score: 9.1, Package: "maven/org.example/queue", Below: "2.1"})
	c.publish(testapi.Document{Source: "osv", ID: "CVE-2026-1003", Title: "High possibly_used", Score: 7.5, Package: "maven/org.example/cache", Below: "1.5"})
	// Also publish one withdrawn major on an unused package to test funnel.publicMajor.
	c.publish(testapi.Document{Source: "osv", ID: "CVE-2026-1004", Title: "Withdrawn critical", Score: 9.5, Package: "maven/org.example/notinstalled", Below: "1.5"})
	testdb.Exec(t, api.DB, "UPDATE vulnerability SET withdrawn=true WHERE key='CVE-2026-1004'")
	// Shipping service has an alert that must stay invisible to pay owner.
	c.publish(testapi.Document{Source: "osv", ID: "CVE-2026-1005", Title: "Ship critical", Score: 9.2, Package: "maven/org.example/route", Below: "1.5"})

	// Healthy check when sources are healthy, SBOMs complete (patch coverage to listed for test).
	testdb.Exec(t, api.DB, `UPDATE sbom_revision SET coverage='[{"category":"direct","state":"listed","count":1,"gaps":[]}]'::jsonb`)
	healthyHome := owner.Do("GET", "overview", nil, 200)
	c.is(healthyHome, map[string]string{
		"health.status":          "healthy",
		"health.agentMode":       "off",
		"health.issues.0":        "missing",
		"funnel.publicMajor":     "3",
		"funnel.versionConfirmed": "3",
		"funnel.pendingAnalysis": "3",
		"funnel.codeUsed":        "0",
		"severityBands.total":    "3",
		"severityBands.immediate": "2",
		"severityBands.critical": "2",
		"severityBands.high":     "1",
		"severityBands.medium":   "0",
		"severityBands.low":      "0",
		"severityBands.unscored": "0",
	})

	// Seed stage-2 verdicts for priority sorting: used+immediate (1002) MUST sort ahead of not_used+immediate (1001).
	assessFor := func(cve string) int64 {
		return testapi.Value[int64](api, `SELECT a.id FROM assessment a JOIN vulnerability v ON v.id=a.vulnerability_id
 WHERE v.key=$1 AND a.superseded_at IS NULL LIMIT 1`, cve)
	}
	vulnFor := func(cve string) int64 {
		return testapi.Value[int64](api, `SELECT id FROM vulnerability WHERE key=$1`, cve)
	}
	payBuild := testapi.Value[int64](api, `SELECT id FROM build WHERE name='p1'`)
	testdb.Exec(t, api.DB, `INSERT INTO code_usage_assessment(assessment_id,build_id,vulnerability_id,verdict) VALUES
 ($1,$4,$5,'not_used'),
 ($2,$4,$6,'used'),
 ($3,$4,$7,'possibly_used')`,
		assessFor("CVE-2026-1001"), assessFor("CVE-2026-1002"), assessFor("CVE-2026-1003"),
		payBuild, vulnFor("CVE-2026-1001"), vulnFor("CVE-2026-1002"), vulnFor("CVE-2026-1003"))

	sortedHome := owner.Do("GET", "overview", nil, 200)
	c.is(sortedHome, map[string]string{
		"alerts.items.0.vulnerability.key":    "CVE-2026-1002",
		"alerts.items.0.codeUsageVerdict":     "used",
		"alerts.items.0.severity":             "critical",
		"alerts.items.1.vulnerability.key":    "CVE-2026-1001",
		"alerts.items.1.codeUsageVerdict":     "not_used",
		"alerts.items.2.vulnerability.key":    "CVE-2026-1003",
		"alerts.items.2.codeUsageVerdict":     "possibly_used",
		"alerts.items.2.severity":             "high",
		"funnel.versionConfirmed":             "3",
		"funnel.used":                         "1",
		"funnel.possiblyUsed":                 "1",
		"funnel.codeUsed":                     "2",
		"funnel.notUsed":                      "1",
		"funnel.pendingAnalysis":              "0",
	})

	// Add undetermined + failed job for paySvc -> agent warning consolidated into 1 issue, invisible to shipping.
	shipAssess := assessFor("CVE-2026-1005")
	_ = shipAssess
	cuUndet := testapi.Value[int64](api, `UPDATE code_usage_assessment SET verdict='undetermined',failure_reason='agent_timeout'
 WHERE assessment_id=$1 RETURNING id`, assessFor("CVE-2026-1003"))
	testdb.Exec(t, api.DB, `INSERT INTO analysis_job(code_usage_id,status,finished_at) VALUES($1,'timed_out',now())`, cuUndet)

	warnHome := owner.Do("GET", "overview", nil, 200)
	c.is(warnHome, map[string]string{
		"health.status":            "warning",
		"health.agentUndetermined": "1",
		"health.agentFailed":       "1",
		"health.issues.0.kind":     "agent",
		"health.issues.0.target":   "/assessments?codeUsage=undetermined",
		"health.issues.1":          "missing",
	})
	shipHome := shipping.Do("GET", "overview", nil, 200)
	c.is(shipHome, map[string]string{
		"health.status":            "healthy",
		"health.agentUndetermined": "0",
		"health.agentFailed":       "0",
		"funnel.versionConfirmed":  "1",
	})

	// Security admin sees all 4 active alerts across both services.
	secHome := security.Do("GET", "overview", nil, 200)
	c.is(secHome, map[string]string{
		"funnel.versionConfirmed":  "4",
		"severityBands.total":      "4",
		"health.agentUndetermined": "1",
	})
}

func TestOverviewCriticalHealthAllBandsAndMajorParity(t *testing.T) {
	api := testapi.New(t, testdb.New(t), func(m *http.ServeMux, auth *identity.Server) {
		inventory.Register(m, auth, 1<<20)
		matching.Register(m, auth)
		deployment.Register(m, auth, []string{"production"})
		alerts.Register(m, auth)
		intelligence.Register(m, auth)
		overview.Register(m, auth)
	})
	c := &company{T: t, api: api}
	pay := api.Root.Create("teams", map[string]any{"name": "付款組"})
	owner := api.Member("owner", pay, "team_owner")
	svc := owner.Create("services", map[string]any{"name": "付款", "projectId": owner.Create("projects", map[string]any{"name": "商城", "teamId": pay})})

	testdb.Exec(t, api.DB, "UPDATE source SET enabled=true,active_since=now()-interval '1 hour',last_success=now(),failures=0 WHERE name='OSV Maven'")
	c.build(owner, svc, "p1", "crit@1.0", "high@1.0", "med@1.0", "low@1.0", "kevunscored@1.0", "unscored@1.0")

	// Cover all 5 severity bands + KEV-unscored immediate + 8.9 non-major + withdrawn major.
	c.publish(testapi.Document{Source: "osv", ID: "CVE-2026-2001", Title: "Crit 9.0", Score: 9.0, Package: "maven/org.example/crit", Below: "2.0"})
	c.publish(testapi.Document{Source: "osv", ID: "CVE-2026-2002", Title: "High 8.9", Score: 8.9, Package: "maven/org.example/high", Below: "2.0"})
	// Open alerts at 7.5 first, then revise scores down to medium (5.5) and low (2.5).
	c.publish(testapi.Document{Source: "osv", ID: "CVE-2026-2003", Title: "Med 7.5", Score: 7.5, Package: "maven/org.example/med", Below: "2.0"})
	c.publish(testapi.Document{Source: "osv", ID: "CVE-2026-2003", Title: "Med 5.5", Score: 5.5, Package: "maven/org.example/med", Below: "2.0"})
	c.publish(testapi.Document{Source: "osv", ID: "CVE-2026-2004", Title: "Low 7.5", Score: 7.5, Package: "maven/org.example/low", Below: "2.0"})
	c.publish(testapi.Document{Source: "osv", ID: "CVE-2026-2004", Title: "Low 2.5", Score: 2.5, Package: "maven/org.example/low", Below: "2.0"})
	c.publish(testapi.Document{Source: "osv", ID: "CVE-2026-2005", Title: "KEV Unscored", Package: "maven/org.example/kevunscored", Below: "2.0"})
	c.publish(testapi.Document{Source: "kev", Kind: "kev", ID: "CVE-2026-2005", Title: "KEV Unscored"})
	c.publish(testapi.Document{Source: "osv", ID: "CVE-2026-2007", Title: "Withdrawn Major", Score: 9.9, Package: "maven/org.example/unused", Below: "2.0"})
	testdb.Exec(t, api.DB, "UPDATE vulnerability SET withdrawn=true WHERE key='CVE-2026-2007'")

	testdb.Exec(t, api.DB, `UPDATE sbom_revision SET coverage='[{"category":"direct","state":"listed","count":1,"gaps":[]}]'::jsonb`)

	home := owner.Do("GET", "overview", nil, 200)
	c.is(home, map[string]string{
		"health.status":           "healthy",
		"funnel.publicMajor":      "2",
		"funnel.versionConfirmed": "5",
		"severityBands.total":     "5",
		"severityBands.immediate": "2",
		"severityBands.critical":  "1",
		"severityBands.high":      "1",
		"severityBands.medium":    "1",
		"severityBands.low":       "1",
		"severityBands.unscored":  "1",
	})
	// Exact parity between funnel.publicMajor and GET /vulnerabilities?major=true.
	majorList := owner.Do("GET", "vulnerabilities?major=true", nil, 200)
	if got := testapi.Get(majorList, "total"); got != testapi.Get(home, "funnel.publicMajor") {
		t.Fatalf("vulnerabilities?major=true total=%s != funnel.publicMajor=%s", got, testapi.Get(home, "funnel.publicMajor"))
	}

	// Source failing triggers health.status = 'critical' with kind='source'.
	testdb.Exec(t, api.DB, "UPDATE source SET failures=2 WHERE name='OSV Maven'")
	srcCrit := owner.Do("GET", "overview", nil, 200)
	c.is(srcCrit, map[string]string{
		"health.status":            "critical",
		"health.issues.0.kind":     "source",
		"health.issues.0.severity": "critical",
		"health.issues.0.target":   "/sources",
	})

	// Comparison failed triggers health.status = 'critical' with kind='comparison'.
	testdb.Exec(t, api.DB, "UPDATE source SET failures=0 WHERE name='OSV Maven'")
	testdb.Exec(t, api.DB, `INSERT INTO job(kind,state,failures,payload) VALUES('match','failed',1,'{}'::jsonb)`)
	compCrit := owner.Do("GET", "overview", nil, 200)
	c.is(compCrit, map[string]string{
		"health.status":            "critical",
		"health.issues.0.kind":     "comparison",
		"health.issues.0.severity": "critical",
		"health.issues.0.target":   "/services",
	})
}
