package exposure_test

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"pointer/server/internal/alerts"
	"pointer/server/internal/deployment"
	"pointer/server/internal/exposure"
	"pointer/server/internal/identity"
	"pointer/server/internal/inventory"
	"pointer/server/internal/matching"
	"pointer/server/internal/platform"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

type company struct {
	*testing.T
	api                              *testapi.Server
	owner, reader, helper, stranger  *testapi.Client
	security                         *testapi.Client
	pay, refund, dispatch, shop, own int64
	clock                            time.Time
}

func (c *company) work() {
	c.Helper()
	platform.Drain(c.Context(), c.api.DB, platform.Lane{"sbom.import": inventory.Import, "match": matching.Match})
	if failed := testapi.Value[int](c.api, "SELECT count(*) FROM job WHERE state='failed'"); failed != 0 {
		c.Fatalf("%d jobs failed", failed)
	}
}

func (c *company) publish(id, name, below string, score float64) {
	c.Helper()
	c.api.Publish(testapi.Document{Source: "osv", ID: id, Title: "Flaw in " + name, Score: score, Package: "maven/org.example/" + name, Below: below})
	c.work()
}

// runs reports a complete listing of production, such as "b1.5:8".
func (c *company) runs(service int64, members ...string) {
	c.Helper()
	list := []any{}
	for _, m := range members {
		build, count, _ := strings.Cut(m, ":")
		var n int
		fmt.Sscan(count, &n)
		list = append(list, map[string]any{"buildId": build, "count": n})
	}
	c.clock = c.clock.Add(time.Minute)
	c.owner.Do("POST", fmt.Sprintf("services/%d/deployments/manual", service), map[string]any{"environment": "production", "complete": true,
		"observedAt": c.clock, "evidence": "x", "members": list}, 200, "Idempotency-Key", rand.Text())
}

func (c *company) sbom(build string) string {
	return testapi.Value[string](c.api, "SELECT revision_id::text FROM build WHERE name=$1", build)
}

func (c *company) is(value any, expected map[string]string) {
	c.Helper()
	for path, want := range expected {
		if got := testapi.Get(value, path); got != want {
			c.Errorf("%s is %s, want %s", path, got, want)
		}
	}
}

func start(t *testing.T) *company {
	api := testapi.New(t, testdb.New(t), func(m *http.ServeMux, auth *identity.Server) {
		inventory.Register(m, auth, 1<<20)
		matching.Register(m, auth)
		deployment.Register(m, auth, []string{"production"})
		alerts.Register(m, auth)
		exposure.Register(m, auth)
	})
	c := &company{T: t, api: api, clock: time.Now().Add(-time.Hour)}
	pay, ship := api.Root.Create("teams", map[string]any{"name": "付款組"}), api.Root.Create("teams", map[string]any{"name": "物流組"})
	c.owner, c.reader = api.Member("owner", pay, "team_owner"), api.Member("reader", pay, "viewer")
	c.helper, c.stranger = api.Member("helper", ship, "team_owner"), api.Account("stranger", nil)
	c.security = api.Account("security", map[string]any{"roles": []string{"security_admin"}})
	c.shop = c.owner.Create("projects", map[string]any{"name": "商城", "teamId": pay})
	c.own = c.helper.Create("projects", map[string]any{"name": "運送", "teamId": ship})
	c.pay = c.owner.Create("services", map[string]any{"name": "付款", "projectId": c.shop})
	c.refund = c.owner.Create("services", map[string]any{"name": "退款", "projectId": c.shop})
	c.dispatch = c.helper.Create("services", map[string]any{"name": "派車", "projectId": c.own})
	return c
}

func TestImpact(t *testing.T) {
	c := start(t)
	c.publish("CVE-2026-0001", "ledger", "1.5", 9.1)
	c.owner.Import(c.pay, "b1.4", "app>web@2.0", "web@2.0>core@3.0", "core@3.0>ledger@1.4", "app>queue@1.0")
	c.owner.Import(c.pay, "b1.5", "app>web@2.0", "web@2.0>ledger@1.5", "app>queue@1.0")
	c.owner.Import(c.refund, "r1.0", "ledger@1.4") // No graph.
	c.helper.Import(c.dispatch, "s1.0", "app>ledger@1.5")
	c.work()
	c.runs(c.pay, "b1.4:2", "b1.5:8")

	path := "vulnerabilities/cve-2026-0001/impact"
	seen := c.reader.Do("GET", path, nil, 200)
	c.is(seen, map[string]string{"total": "2", "items.0.service.name": "付款", "items.0.project.name": "商城", "items.0.team.name": "付款組",
		"items.0.alerts.0.state": "open", "items.0.alerts.0.environment": "production", "items.0.alerts.1": "missing",
		"items.0.environments.0.state": "confirmed", "items.0.environments.0.versions.0.build": "b1.4", "items.0.environments.0.versions.0.verdict": "confirmed", "items.0.environments.0.versions.0.count": "2",
		"items.0.environments.0.versions.1.verdict": "none", "items.0.total": "1", "items.0.hits.0.component.version": "1.4", "items.0.hits.0.running.0.count": "2",
		"items.0.hits.0.path.0.name": "b1.4", "items.0.hits.0.path.1.name": "org.example/web", "items.0.hits.0.path.2.name": "org.example/core", "items.0.hits.0.path.3": "missing",
		"items.1.service.name": "退款", "items.1.hits.0.path": "<nil>", "items.1.hits.0.component.category": "unlinked", "items.1.environments.0": "missing",
		"items.0.canWork": "false"})
	c.is(c.owner.Do("GET", path, nil, 200), map[string]string{"items.0.canWork": "true"})
	payTeamID := testapi.Value[int64](c.api, "SELECT id FROM team WHERE name='付款組'")
	dev := c.api.Member("dev", payTeamID, "developer")
	c.is(dev.Do("GET", path, nil, 200), map[string]string{"items.0.canWork": "true"})
	c.is(c.security.Do("GET", path, nil, 200), map[string]string{"total": "2", "items.0.canWork": "true"})
	c.is(c.helper.Do("GET", path, nil, 200), map[string]string{"total": "0"})
	c.is(c.stranger.Do("GET", path, nil, 200), map[string]string{"total": "0", "items.0": "missing"})
	c.reader.Do("GET", "vulnerabilities/CVE-2026-9999/impact", nil, 404)

	// Help with one service opens that service and nothing else of the project.
	version := testapi.Value[int](c.api, "SELECT version FROM service WHERE id=$1", c.pay)
	ship := testapi.Value[int64](c.api, "SELECT id FROM team WHERE name='物流組'")
	c.owner.Do("PUT", fmt.Sprintf("services/%d/grants", c.pay), map[string]any{"version": version, "teamIds": []int64{ship}}, 200)
	c.is(c.helper.Do("GET", path, nil, 200), map[string]string{"total": "1", "items.0.service.name": "付款"})
	c.is(c.helper.Do("GET", "projects", nil, 200), map[string]string{"total": "2", "items.0.name": "商城", "items.0.services": "1", "items.0.alerts.immediate": "1", "items.1.name": "運送"})
	c.is(c.owner.Do("GET", fmt.Sprintf("projects/%d", c.shop), nil, 200), map[string]string{"services": "2", "alerts.immediate": "2", "team.name": "付款組"})
	c.stranger.Do("GET", fmt.Sprintf("projects/%d", c.shop), nil, 404)
	c.is(c.helper.Do("GET", fmt.Sprintf("services?project=%d", c.shop), nil, 200), map[string]string{"total": "1", "items.0.running.0": "1.4", "items.0.running.1": "1.5", "items.0.project.name": "商城", "items.0.alerts.immediate": "1"})
	c.is(c.owner.Do("GET", "services", nil, 200), map[string]string{"items.1.running": "<nil>", "items.1.assessed": "true"})

	// The tree leads to the hit first.
	tree := "sboms/" + c.sbom("b1.4") + "/dependencies"
	top := c.reader.Do("GET", tree, nil, 200)
	c.is(top, map[string]string{"total": "2", "items.0.name": "org.example/web", "items.0.leads": "true", "items.0.risk.confirmed": "0", "items.0.children": "1", "items.1.leads": "false"})
	below := c.reader.Do("GET", tree+"?parent="+testapi.Get(top, "items.0.id"), nil, 200)
	last := c.reader.Do("GET", tree+"?parent="+testapi.Get(below, "items.0.id"), nil, 200)
	c.is(last, map[string]string{"items.0.name": "org.example/ledger", "items.0.risk.confirmed": "1", "items.0.risk.score": "9.1", "items.0.children": "0"})
	c.is(c.reader.Do("GET", tree+"?risk=1", nil, 200), map[string]string{"total": "1"})
	c.is(c.reader.Do("GET", "sboms/"+c.sbom("r1.0")+"/dependencies", nil, 200), map[string]string{"total": "0"})
	c.stranger.Do("GET", tree, nil, 404)
	c.is(c.reader.Do("GET", "sboms/"+c.sbom("b1.5")+"/dependencies?parent="+testapi.Get(top, "items.0.id"), nil, 200), map[string]string{"total": "0"})
}

func TestComparison(t *testing.T) {
	c := start(t)
	c.publish("CVE-2026-0001", "ledger", "1.5", 9.1)
	c.publish("CVE-2026-0002", "queue", "3.0", 7.5)
	c.publish("CVE-2026-0003", "report", "2.0", 6.0)
	c.publish("CVE-2026-0004", "mail", "2.0", 5.0)
	c.owner.Import(c.pay, "b1.0", "app>ledger@1.0", "app>queue@1.0", "app>mail@1.0", "app>stable@1.0", "app>stable@2.0")
	c.owner.Import(c.pay, "b1.1", "app>ledger@1.4", "app>queue@1.0")
	c.owner.Import(c.pay, "b1.2", "app>ledger@1.5", "app>queue@2.0", "app>report@1.0", "app>stable@1.0", "app>stable@2.0")
	c.owner.Import(c.pay, "b1.3") // Lists nothing at all.
	c.owner.Import(c.refund, "r1.0", "app>ledger@1.5")
	c.work()
	c.runs(c.pay, "b1.0:3", "b1.2:7")
	first, third, bare := c.sbom("b1.0"), c.sbom("b1.2"), c.sbom("b1.3")
	path := fmt.Sprintf("services/%d/comparison", c.pay)
	query := "?from=" + first + "&to=" + third

	// The first and the third inventory, with the second one left out.
	c.is(c.reader.Do("GET", path+query, nil, 200), map[string]string{"from.build.name": "b1.0", "to.build.name": "b1.2", "to.judged": "current", "to.running.0.count": "7",
		"components.changed": "2", "components.added": "1", "components.removed": "1", "components.unchanged": "1",
		"vulnerabilities.introduced": "1", "vulnerabilities.fixed": "2", "vulnerabilities.remaining": "1", "vulnerabilities.unclear": "0",
		"production.0.state": "confirmed", "production.0.versions.0.build": "b1.0"})
	c.is(c.reader.Do("GET", path+"/components"+query, nil, 200), map[string]string{"total": "4", "items.0.name": "org.example/ledger", "items.0.change": "changed", "items.0.from.0": "1.0", "items.0.to.0": "1.5",
		"items.2.change": "added", "items.2.from.0": "missing", "items.3.name": "org.example/mail"})
	c.is(c.reader.Do("GET", path+"/components"+query+"&change=unchanged", nil, 200), map[string]string{"total": "1", "items.0.to.1": "2.0"})
	list := c.reader.Do("GET", path+"/vulnerabilities"+query, nil, 200)
	c.is(list, map[string]string{"total": "4", "items.0.key": "CVE-2026-0003", "items.0.change": "introduced", "items.0.from": "<nil>",
		"items.1.key": "CVE-2026-0002", "items.1.change": "remaining", "items.1.to.components.0": "org.example/queue 2.0",
		// The inventory is repaired, yet three instances of the old build run.
		"items.2.key": "CVE-2026-0001", "items.2.change": "fixed", "items.2.running.0.build": "b1.0", "items.2.running.0.count": "3", "items.2.alert.state": "open", "items.3.key": "CVE-2026-0004", "items.3.alert": "<nil>"})
	c.runs(c.pay, "b1.2:10")
	c.is(c.reader.Do("GET", path+"/vulnerabilities"+query+"&change=fixed", nil, 200), map[string]string{"total": "2", "items.0.key": "CVE-2026-0001", "items.0.running.0": "missing", "items.0.unproven.0": "missing"})
	// Builds without an inventory, or without that class in it, prove nothing.
	c.runs(c.pay, "b1.2:10", "b1.3:1", "b9.9:1")
	c.is(c.reader.Do("GET", path+"/vulnerabilities"+query+"&change=fixed", nil, 200), map[string]string{"items.0.running.0": "missing", "items.0.unproven.0": "b1.3", "items.0.unproven.1": "b9.9", "items.0.unproven.2": "missing"})
	c.runs(c.pay, "b1.2:10")
	// Backwards, a repair becomes a new vulnerability.
	c.is(c.reader.Do("GET", path+"?from="+third+"&to="+first, nil, 200), map[string]string{"vulnerabilities.introduced": "2", "vulnerabilities.fixed": "1"})
	// An inventory that leaves the class out proves no repair.
	c.is(c.reader.Do("GET", path+"?from="+first+"&to="+bare, nil, 200), map[string]string{"vulnerabilities.fixed": "0", "vulnerabilities.unclear": "3", "components.removed": "4"})

	c.reader.Do("GET", path+"?from="+first+"&to="+first, nil, 422)
	c.reader.Do("GET", path+"?from="+first, nil, 422)
	c.reader.Do("GET", path+"?from="+first+"&to="+c.sbom("r1.0"), nil, 404)
	c.helper.Do("GET", path+query, nil, 404)
	c.helper.Do("GET", path+"/vulnerabilities"+query, nil, 404)

	// Two warnings about b1.1 and two cases in production. The repaired one
	// stays unfinished until somebody closes it.
	trend := c.reader.Do("GET", fmt.Sprintf("services/%d/trend", c.pay), nil, 200)
	c.is(trend, map[string]string{"builds.0.name": "b1.0", "builds.0.critical": "1", "builds.0.high": "1", "builds.0.medium": "1", "builds.2.critical": "0", "builds.2.running.0.environment": "production",
		"builds.3.critical": "0", "builds.4": "missing", "weeks.7.opened": "4", "weeks.7.closed": "0", "weeks.7.unfinished": "4", "weeks.8": "missing", "weeks.0.unfinished": "0"})
	c.helper.Do("GET", fmt.Sprintf("services/%d/trend", c.pay), nil, 404)

	// A newer import of the same build replaces the judged one, which stays as it was.
	c.owner.Import(c.pay, "b1.2", "app>ledger@1.5")
	c.work()
	c.is(c.reader.Do("GET", path+"?from="+third+"&to="+c.sbom("b1.2"), nil, 200), map[string]string{"from.judged": "frozen", "from.effective": "false", "to.number": "2", "vulnerabilities.fixed": "2"})
}

func TestComponents(t *testing.T) {
	c := start(t)
	c.publish("CVE-2026-0001", "ledger", "1.5", 9.1)
	c.owner.Import(c.pay, "b1.4", "app>web@2.0", "web@2.0>ledger@1.4")
	c.owner.Import(c.pay, "b1.5", "app>web@2.0", "web@2.0>ledger@1.5")
	c.owner.Import(c.refund, "r1.0", "app>ledger@1.4", "app>secret@1.0")
	c.helper.Import(c.dispatch, "s1.0", "app>ledger@1.5", "app>route@1.0")
	c.work()
	c.runs(c.pay, "b1.5:3")

	mine := c.reader.Do("GET", "components", nil, 200)
	c.is(mine, map[string]string{"total": "3", "items.0.name": "org.example/ledger", "items.0.package": "maven/org.example/ledger", "items.0.services": "2", "items.0.versions": "2", "items.0.confirmed": "1", "items.0.score": "9.1", "items.1.name": "org.example/secret"})
	c.is(c.reader.Do("GET", "components?risk=1", nil, 200), map[string]string{"total": "1", "items.0.confirmed": "1"})
	c.is(c.helper.Do("GET", "components?risk=1", nil, 200), map[string]string{"total": "0"})
	c.is(c.security.Do("GET", "components?risk=1&q=LEDGER", nil, 200), map[string]string{"total": "1", "items.0.services": "3", "items.0.confirmed": "1"})
	c.is(c.security.Do("GET", "components?risk=1&q=route", nil, 200), map[string]string{"total": "0"})
	c.is(c.reader.Do("GET", "components?limit=1&cursor=1", nil, 200), map[string]string{"items.0.name": "org.example/secret", "nextCursor": "2"})
	c.is(c.reader.Do("GET", "components?limit=1&cursor=2", nil, 200), map[string]string{"items.0.name": "org.example/web", "nextCursor": "<nil>"})
	c.is(c.helper.Do("GET", "components", nil, 200), map[string]string{"total": "2", "items.0.services": "1", "items.0.versions": "1", "items.0.confirmed": "0", "items.1.name": "org.example/route"})
	c.is(c.helper.Do("GET", "components?q=secret", nil, 200), map[string]string{"total": "0"})
	c.is(c.security.Do("GET", "components?q=LEDGER", nil, 200), map[string]string{"total": "1", "items.0.services": "3"})
	c.is(c.stranger.Do("GET", "components", nil, 200), map[string]string{"total": "0"})

	id := testapi.Get(mine, "items.0.id")
	c.is(c.reader.Do("GET", "components/"+id, nil, 200), map[string]string{"releases.0.version": "1.5", "releases.0.production": "1", "releases.1.version": "1.4", "releases.1.confirmed": "1", "releases.1.services": "2",
		"vulnerabilities.0.key": "CVE-2026-0001", "vulnerabilities.0.versions.0": "1.4", "vulnerabilities.0.services": "2"})
	c.is(c.helper.Do("GET", "components/"+id, nil, 200), map[string]string{"releases.0.version": "1.5", "releases.0.production": "0", "releases.1": "missing", "vulnerabilities.0": "missing"})
	c.stranger.Do("GET", "components/"+id, nil, 404)
	c.helper.Do("GET", "components/"+testapi.Get(mine, "items.1.id"), nil, 404)
	c.is(c.reader.Do("GET", "components/"+id+"/occurrences", nil, 200), map[string]string{"total": "3", "items.0.build.name": "b1.5", "items.0.running.0.count": "3", "items.0.path.1.name": "org.example/web", "items.1.risk.confirmed": "1"})
	c.is(c.reader.Do("GET", "components/"+id+"/occurrences?version=1.4", nil, 200), map[string]string{"total": "2"})
	c.is(c.helper.Do("GET", "components/"+id+"/occurrences", nil, 200), map[string]string{"total": "1", "items.0.service.name": "派車"})
}

func TestUnlistedUnknownExposure(t *testing.T) {
	c := start(t)
	c.publish("CVE-2026-0001", "ledger", "1.5", 9.1)
	testdb.Exec(t, c.api.DB, "UPDATE affected_package SET otherwise='unknown'")
	c.owner.Import(c.pay, "b1.4", "app>ledger@1.4")
	c.owner.Import(c.pay, "b1.6", "app>ledger@1.6")
	c.work()
	c.runs(c.pay, "b1.6:4")

	seen := c.reader.Do("GET", "vulnerabilities/CVE-2026-0001/impact", nil, 200)
	c.is(seen, map[string]string{
		"total": "1",
		"items.0.environments.0.versions.0.verdict": "unknown",
		"items.0.environments.0.versions.0.reason":  "unlisted_version",
		"items.0.hits.0.verdict":                    "undetermined",
		"items.0.hits.0.reason":                     "unlisted_version",
		"items.0.hits.1.verdict":                    "confirmed",
	})

	pair := "?from=" + c.sbom("b1.4") + "&to=" + c.sbom("b1.6")
	comp := c.reader.Do("GET", fmt.Sprintf("services/%d/comparison", c.pay)+pair, nil, 200)
	c.is(comp, map[string]string{"vulnerabilities.fixed": "0", "vulnerabilities.unclear": "1"})
	list := c.reader.Do("GET", fmt.Sprintf("services/%d/comparison/vulnerabilities", c.pay)+pair, nil, 200)
	c.is(list, map[string]string{"items.0.change": "unclear", "items.0.unproven.0": "b1.6"})
}

func TestImpactCodeUsageSortingAndEvidence(t *testing.T) {
	c := start(t)
	c.publish("CVE-2026-0001", "ledger", "1.5", 9.1)
	c.owner.Import(c.pay, "b1.4-not", "app>web@2.0", "web@2.0>ledger@1.4")
	c.owner.Import(c.pay, "b1.4-used", "app>web@2.0", "web@2.0>ledger@1.4")
	c.work()
	c.runs(c.pay, "b1.4-not:2", "b1.4-used:2")

	vulnID := testapi.Value[int64](c.api, "SELECT id FROM vulnerability WHERE key='CVE-2026-0001'")
	notAssess := testapi.Value[int64](c.api, `SELECT a.id FROM assessment a JOIN build b ON b.revision_id=a.revision_id WHERE b.name='b1.4-not' AND a.superseded_at IS NULL AND a.vulnerability_id=$1`, vulnID)
	usedAssess := testapi.Value[int64](c.api, `SELECT a.id FROM assessment a JOIN build b ON b.revision_id=a.revision_id WHERE b.name='b1.4-used' AND a.superseded_at IS NULL AND a.vulnerability_id=$1`, vulnID)
	notBuild := testapi.Value[int64](c.api, `SELECT id FROM build WHERE name='b1.4-not'`)
	usedBuild := testapi.Value[int64](c.api, `SELECT id FROM build WHERE name='b1.4-used'`)

	testdb.Exec(t, c.api.DB, `UPDATE build SET repo_url='https://github.com/org/pay',commit_sha=$1,source_provider='github' WHERE id=$2`, strings.Repeat("a", 40), usedBuild)
	testdb.Exec(t, c.api.DB, `INSERT INTO code_usage_assessment(assessment_id,build_id,vulnerability_id,verdict) VALUES($1,$2,$3,'not_used')
 ON CONFLICT (assessment_id) WHERE superseded_at IS NULL DO UPDATE SET verdict='not_used',failure_reason=''`, notAssess, notBuild, vulnID)
	testdb.Exec(t, c.api.DB, `INSERT INTO code_usage_assessment(assessment_id,build_id,vulnerability_id,verdict,evidence_chain)
 VALUES($1,$2,$3,'used','[{"dependencyPath":[],"callSites":[{"file":"Main.java","line":12}]}]'::jsonb)
 ON CONFLICT (assessment_id) WHERE superseded_at IS NULL DO UPDATE SET verdict='used',failure_reason='',evidence_chain=excluded.evidence_chain`, usedAssess, usedBuild, vulnID)

	seen := c.reader.Do("GET", "vulnerabilities/CVE-2026-0001/impact", nil, 200)
	c.is(seen, map[string]string{
		"items.0.hits.0.build.name":                                 "b1.4-used",
		"items.0.hits.0.source.sourceProvider":                      "github",
		"items.0.hits.0.codeUsage.verdict":                          "used",
		"items.0.hits.0.codeUsage.evidenceChain.0.callSites.0.file": "Main.java",
		"items.0.hits.1.build.name":                                 "b1.4-not",
		"items.0.hits.1.source":                                     "<nil>",
		"items.0.hits.1.codeUsage.verdict":                          "not_used",
	})
}
