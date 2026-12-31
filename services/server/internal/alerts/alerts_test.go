package alerts_test

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/alerts"
	"pointer/server/internal/deployment"
	"pointer/server/internal/identity"
	"pointer/server/internal/inventory"
	"pointer/server/internal/matching"
	"pointer/server/internal/platform"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

// company is one installation with a payment service and a shipping team.
type company struct {
	*testing.T
	api                                       *testapi.Server
	owner, developer, viewer, other, security *testapi.Client
	service, hours                            int64
	packages                                  []string
}

func start(t *testing.T) *company {
	api := testapi.New(t, testdb.New(t), func(m *http.ServeMux, auth *identity.Server) {
		inventory.Register(m, auth, 1<<20)
		matching.Register(m, auth)
		deployment.Register(m, auth, []string{"production"})
		alerts.Register(m, auth)
	})
	pay := api.Root.Create("teams", map[string]any{"name": "付款組"})
	ship := api.Root.Create("teams", map[string]any{"name": "物流組"})
	c := &company{T: t, api: api, packages: []string{"ledger"}, hours: -100, developer: api.Member("developer", pay, "developer"), viewer: api.Member("viewer", pay, "viewer"),
		other: api.Member("other", ship, "team_owner"), security: api.Account("security", map[string]any{"roles": []string{"security_admin"}}),
		// This owner is a security administrator too, and still cannot approve alone.
		owner: api.Account("owner", map[string]any{"roles": []string{"security_admin"}, "memberships": []any{map[string]any{"teamId": pay, "role": "team_owner"}}})}
	project := c.owner.Create("projects", map[string]any{"name": "商城", "teamId": pay})
	c.service = c.owner.Create("services", map[string]any{"name": "付款", "projectId": project})
	return c
}

func (c *company) work() {
	c.Helper()
	platform.Drain(c.Context(), c.api.DB, platform.Lane{"sbom.import": inventory.Import, "match": matching.Match})
	if failed := testapi.Value[int](c.api, "SELECT count(*) FROM job WHERE state='failed'"); failed != 0 {
		c.Fatalf("%d jobs failed", failed)
	}
}

// build imports the configured direct dependencies at the given version.
// Without a version, the file lists no dependency at all.
func (c *company) build(name, version string, fields ...string) {
	c.Helper()
	parts, edges := "", ""
	if version != "" {
		var components, refs, leaves []string
		for _, pkg := range c.packages {
			components = append(components, fmt.Sprintf(`{"bom-ref":%[1]q,"type":"library","group":"org.example","name":%[1]q,"version":%[2]q,"purl":"pkg:maven/org.example/%[1]s@%[2]s"}`, pkg, version))
			refs = append(refs, fmt.Sprintf("%q", pkg))
			leaves = append(leaves, fmt.Sprintf(`{"ref":%q}`, pkg))
		}
		parts = strings.Join(components, ",")
		edges = fmt.Sprintf(`,"dependencies":[{"ref":"app","dependsOn":[%s]},%s]`, strings.Join(refs, ","), strings.Join(leaves, ","))
	}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for i := 0; i < len(fields); i += 2 {
		form.WriteField(fields[i], fields[i+1])
	}
	form.WriteField("buildId", name)
	form.WriteField("version", name)
	part, _ := form.CreateFormFile("file", "bom.json")
	fmt.Fprintf(part, `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"bom-ref":"app","type":"application","name":%q}},"components":[%s]%s}`, name, parts, edges)
	form.Close()
	c.owner.Do("POST", fmt.Sprintf("services/%d/sboms", c.service), testapi.Upload{Type: form.FormDataContentType(), Body: body.Bytes()}, 202, "Idempotency-Key", rand.Text())
	c.work()
}

// publish states that versions below the limit are affected.
func (c *company) publish(source, below string, base float64) {
	c.Helper()
	testapi.Value[int64](c.api, `WITH s AS (INSERT INTO source(name,kind,url,trust,interval_minutes) VALUES($1,'osv','https://'||$1,'A',60)
  ON CONFLICT (name) DO UPDATE SET trust='A' RETURNING id),
 d AS (INSERT INTO document(source_id,external_id,kind) SELECT id,'CVE-2026-0001',CASE WHEN $1='kev' THEN 'kev' ELSE 'vulnerability' END FROM s
  ON CONFLICT (source_id,external_id) DO UPDATE SET kind=excluded.kind RETURNING id),
 r AS (INSERT INTO document_revision(document_id,digest,title,body,url,raw) SELECT id,sha256(gen_random_uuid()::text::bytea),'合成公告','','https://'||$1||'/1','{}' FROM d RETURNING id),
 p AS (INSERT INTO affected_package(revision_id,package_key,name,otherwise,spans)
  SELECT id,'maven/org.example/'||pkg,'org.example/'||pkg,'unaffected',jsonb_build_array(jsonb_build_object('status','affected','from','0','before',$2::text)) FROM r,unnest($4::text[]) pkg WHERE $2::text<>''),
 w AS (INSERT INTO score_revision(revision_id,origin,cvss,vector,base) SELECT id,$1,'3.1','synthetic',$3::float8 FROM r WHERE $3>0),
 v AS (INSERT INTO vulnerability(key) VALUES('CVE-2026-0001') ON CONFLICT (key) DO UPDATE SET version=vulnerability.version+1 RETURNING id),
 l AS (INSERT INTO document_vulnerability SELECT d.id,v.id FROM d,v ON CONFLICT DO NOTHING),
 j AS (INSERT INTO job(kind,payload) SELECT 'match',jsonb_build_object('vulnerabilities',jsonb_build_array(id)) FROM v)
 SELECT r.id FROM r`, source, below, base, c.packages)
	testdb.Exec(c.T, c.api.DB, "UPDATE document d SET revision_id=(SELECT max(id) FROM document_revision WHERE document_id=d.id)")
	c.work()
}

// deploy reports what runs in production, one hour after the former report.
func (c *company) deploy(complete bool, builds ...string) {
	c.Helper()
	c.hours++
	members := []any{}
	for _, name := range builds {
		members = append(members, map[string]any{"buildId": name, "count": 5})
	}
	c.owner.Do("POST", fmt.Sprintf("services/%d/deployments/manual", c.service), map[string]any{"environment": "production", "complete": complete,
		"observedAt": time.Now().Add(time.Duration(c.hours) * time.Hour), "evidence": "合成紀錄", "members": members}, 200, "Idempotency-Key", rand.Text())
}

func (c *company) want(want string) {
	c.Helper()
	got := testapi.Value[string](c.api, `SELECT coalesce(string_agg(concat_ws(' ',CASE WHEN a.build_id IS NULL THEN 'production' ELSE 'build' END,a.state,a.standing,a.urgency,a.score,
  (SELECT string_agg(b.name||'='||x.state,',' ORDER BY b.name) FROM alert_version x JOIN build b ON b.id=x.build_id WHERE x.alert_id=a.id)),'; ' ORDER BY a.id),'') FROM alert a`)
	if got != want {
		c.Fatalf("got  %s\nwant %s", got, want)
	}
}

func (c *company) notices(want string) {
	c.Helper()
	got := testapi.Value[string](c.api, "SELECT coalesce(string_agg(alert_id||' '||event||' '||urgency,', ' ORDER BY id),'') FROM notice")
	if got != want {
		c.Fatalf("notices: got %s, want %s", got, want)
	}
}

func (c *company) version(id int) any {
	return testapi.Value[int](c.api, "SELECT version FROM alert WHERE id=$1", id)
}

func (c *company) act(who *testapi.Client, id, status int, action string) map[string]any {
	c.Helper()
	return who.Do("POST", fmt.Sprintf("alerts/%d/actions", id), map[string]any{"version": c.version(id), "action": action}, status)
}

func (c *company) blockers(id int, want string) {
	c.Helper()
	view := c.viewer.Do("GET", fmt.Sprintf("alerts/%d", id), nil, 200)
	blockers, ok := view["blockers"].([]any)
	if !ok {
		c.Fatalf("alert %d: expected blockers array, got %v", id, view["blockers"])
	}
	words := []string{}
	for _, b := range blockers {
		item := b.(map[string]any)
		words = append(words, item["code"].(string)+fmt.Sprint(item["builds"]))
	}
	if got := strings.Join(words, " "); got != want {
		c.Errorf("blockers: got %s, want %s", got, want)
	}
}

func (c *company) is(value any, path, want string) {
	c.Helper()
	if got := testapi.Get(value, path); got != want {
		c.Errorf("%s is %s, want %s", path, got, want)
	}
}

func TestFromWarningToVerifiedFix(t *testing.T) {
	c := start(t)
	c.build("b14", "1.4")
	c.build("b15", "1.5")
	c.want("")
	c.publish("vendor", "1.5", 9.8)
	c.want("build open affected immediate 9.8 b14=affected")
	c.deploy(true, "b14")
	warning := "build promoted affected immediate 9.8 b14=affected; "
	c.want(warning + "production open affected immediate 9.8 b14=affected")
	c.notices("1 opened immediate, 2 opened immediate")

	c.act(c.viewer, 2, 403, "acknowledge")
	c.act(c.other, 2, 404, "acknowledge")
	c.act(c.api.Root, 2, 404, "acknowledge")
	c.act(c.developer, 2, 409, "fix")
	for _, action := range []string{"acknowledge", "start", "fix"} {
		c.act(c.developer, 2, 200, action)
	}
	c.is(c.act(c.developer, 2, 409, "verify"), "code", "not_proven")
	c.blockers(2, "still_affected[b14]")
	c.deploy(true, "b14", "b15")
	c.blockers(2, "still_affected[b14]")
	c.deploy(false, "b15")
	c.act(c.developer, 2, 409, "verify")
	c.want(warning + "production fixed affected immediate 9.8 b14=affected")
	c.deploy(true, "b15")
	c.want(warning + "production fixed cleared immediate 9.8 b14=exited")
	c.is(c.act(c.developer, 2, 409, "exclude"), "code", "not_excluded")
	c.act(c.developer, 2, 200, "verify")
	c.is(c.act(c.developer, 2, 409, "start"), "code", "wrong_state")
	c.notices("1 opened immediate, 2 opened immediate")

	// A rollback starts a new case that names the earlier one.
	c.deploy(true, "b14", "b15")
	c.want(warning + "production closed cleared immediate 9.8 b14=exited; production open affected immediate 9.8 b14=affected")
	c.notices("1 opened immediate, 2 opened immediate, 3 opened immediate")
	view := c.viewer.Do("GET", "alerts/3", nil, 200)
	c.is(view, "predecessor.id", "2")
	c.is(view, "assignee", "<nil>")
	c.is(view, "versions.0.assessment.component", "org.example/ledger 1.4")
	c.is(c.viewer.Do("GET", "alerts/2", nil, 200), "successor.id", "3")
	history := c.viewer.Do("GET", "alerts/2/activities", nil, 200)
	c.is(history, "items.0.action", "verify")
	c.is(history, "items.0.actor.name", "developer")
	c.is(history, "items.0.detail.running.b15", "5")

	// The same facts once more leave everything as it is.
	lines := testapi.Value[int](c.api, "SELECT count(*) FROM alert_activity")
	testdb.Exec(t, c.api.DB, "INSERT INTO job(kind,payload) SELECT kind,payload FROM job WHERE kind='match'")
	c.work()
	c.publish("vendor", "1.5", 9.8)
	c.deploy(true, "b14", "b15")
	if now := testapi.Value[int](c.api, "SELECT count(*) FROM alert_activity"); now != lines {
		t.Errorf("repeated facts added %d lines", now-lines)
	}
	for _, client := range []*testapi.Client{c.other, c.api.Root} {
		c.is(client.Do("GET", "alerts", nil, 200), "total", "0")
		client.Do("GET", "alerts/3", nil, 404)
		client.Do("GET", "alerts/3/activities", nil, 404)
	}
	c.is(c.viewer.Do("GET", "alerts?state=active&q=cve-2026-0001", nil, 200), "total", "1")
	testdb.Exec(t, c.api.DB, `INSERT INTO vulnerability_alias(alias,vulnerability_id) SELECT 'GHSA-aaaa-bbbb-cccc',id FROM vulnerability WHERE key='CVE-2026-0001'`)
	c.is(c.viewer.Do("GET", "alerts?state=active&q=ghsa-AAAA-bbbb-cccc", nil, 200), "total", "1")
	if n := testapi.Value[int](c.api, "SELECT count(*) FROM audit_event WHERE action='alert.verify' AND result='success'"); n != 1 {
		t.Errorf("%d closings in the audit", n)
	}
}

func TestThresholdsAndRises(t *testing.T) {
	c := start(t)
	c.build("b14", "1.4")
	c.publish("vendor", "1.5", 6.9)
	c.want("")
	c.publish("vendor", "1.5", 7.5)
	c.want("build open affected daily 7.5 b14=affected")
	c.publish("vendor", "1.5", 7.6)
	c.notices("1 opened daily")
	c.publish("kev", "", 0)
	c.publish("kev", "", 0)
	c.want("build open affected immediate 7.6 b14=affected")
	c.notices("1 opened daily, 1 raised immediate")
	c.publish("vendor", "1.5", 9.0)
	c.notices("1 opened daily, 1 raised immediate, 1 raised immediate")
	c.publish("vendor", "1.5", 9.1)
	c.publish("vendor", "1.5", 6.0)
	c.want("build open affected immediate 6.0 b14=affected")
	c.notices("1 opened daily, 1 raised immediate, 1 raised immediate")
}

func TestAcceptedRisk(t *testing.T) {
	c := start(t)
	c.build("b14", "1.4")
	c.publish("vendor", "1.6", 8.9)
	c.deploy(true, "b14")
	build := testapi.Value[int64](c.api, "SELECT id FROM build WHERE name='b14'")
	request := func(who *testapi.Client, status int, change map[string]any) map[string]any {
		t.Helper()
		body := map[string]any{"version": c.version(2), "builds": []int64{build}, "rationale": "合成理由", "expiresAt": time.Now().Add(time.Hour)}
		for name, value := range change {
			body[name] = value
		}
		return who.Do("POST", "alerts/2/risk-requests", body, status)
	}
	decide := func(who *testapi.Client, id any, status int, approve bool) map[string]any {
		t.Helper()
		return who.Do("POST", fmt.Sprintf("risk-requests/%v/decisions", id), map[string]any{"version": c.version(2), "approve": approve, "reason": "合成依據"}, status)
	}
	c.is(request(c.owner, 409, nil), "code", "wrong_state")
	c.act(c.developer, 2, 200, "acknowledge")
	c.act(c.developer, 2, 200, "start")
	request(c.developer, 403, nil)
	request(c.security, 403, nil)
	request(c.owner, 422, map[string]any{"rationale": " "})
	request(c.owner, 422, map[string]any{"builds": []int64{}})
	c.is(request(c.owner, 422, map[string]any{"builds": []int64{build, 999}}), "code", "scope")
	request(c.owner, 422, map[string]any{"expiresAt": nil})
	c.is(request(c.owner, 422, map[string]any{"expiresAt": time.Now().Add(400 * 24 * time.Hour)}), "code", "term")
	request(c.owner, 409, map[string]any{"version": 1})
	first := testapi.Get(request(c.owner, 200, nil), "id")
	request(c.owner, 409, nil)
	c.is(decide(c.owner, first, 403, true), "code", "own_request")
	decide(c.developer, first, 403, true)
	decide(c.security, first, 200, false)
	decide(c.security, first, 409, true)
	second := testapi.Get(request(c.owner, 200, nil), "id")
	decide(c.security, second, 200, true)
	c.want("build promoted affected daily 8.9 b14=affected; production accepted affected daily 8.9 b14=affected")

	// A rise to critical asks for a new review at once.
	before := "1 opened daily, 2 opened daily"
	c.notices(before)
	c.publish("vendor", "1.6", 9.0)
	c.want("build promoted affected daily 8.9 b14=affected; production review affected immediate 9.0 b14=affected")
	before += ", 2 raised immediate"
	c.notices(before)
	decide(c.security, testapi.Get(request(c.owner, 200, nil), "id"), 200, true)

	// So does a version that the approval did not cover.
	c.build("b15", "1.5")
	c.deploy(true, "b14", "b15")
	before += ", 3 opened immediate, 2 scope_changed immediate"
	c.notices(before)
	c.want("build promoted affected daily 8.9 b14=affected; production review affected immediate 9.0 b14=affected,b15=affected; " +
		"build promoted affected immediate 9.0 b15=affected")
	both := []int64{build, testapi.Value[int64](c.api, "SELECT id FROM build WHERE name='b15'")}
	decide(c.security, testapi.Get(request(c.owner, 200, map[string]any{"builds": both}), "id"), 200, true)

	// The term ends while the risk remains.
	if done, err := alerts.Expire(t.Context(), c.api.DB); err != nil || !done {
		t.Fatal("an acceptance ended early", err)
	}
	testdb.Exec(t, c.api.DB, "UPDATE alert SET accepted_until=now()-interval '1 second' WHERE state='accepted'")
	for _, want := range []bool{false, true} {
		if done, err := alerts.Expire(t.Context(), c.api.DB); err != nil || done != want {
			t.Fatal(done, err)
		}
	}
	c.notices(before + ", 2 expired immediate")
	view := c.viewer.Do("GET", "alerts/2", nil, 200)
	c.is(view, "state", "open")
	c.is(view, "requests.0.decision", "approved")
	c.is(view, "requests.0.decidedBy.name", "security")
	c.is(view, "requests.3.decision", "rejected")
	if view["waitingSince"] == nil {
		t.Error("the reopened alert waits for nobody")
	}
}

func TestClosingNeedsProof(t *testing.T) {
	c := start(t)
	c.build("b14", "1.4")
	c.build("b15", "1.5")
	c.publish("vendor", "1.5", 9.8)
	c.deploy(false, "b14")
	for _, action := range []string{"acknowledge", "start", "fix"} {
		c.act(c.developer, 2, 200, action)
	}
	c.blockers(2, "no_snapshot[] still_affected[b14]")
	c.deploy(true, "b15", "b16")
	c.blockers(2, "no_inventory[b16]")
	// An inventory without this class of components proves nothing.
	c.build("b16", "")
	c.blockers(2, "not_listed[b16]")
	c.act(c.developer, 2, 409, "verify")
	c.deploy(true, "b15")
	c.blockers(2, "")

	// A disputed judgement keeps an alert and opens no new one.
	c.deploy(true, "b14")
	c.want("build promoted affected immediate 9.8 b14=affected; production working affected immediate 9.8 b14=affected")
	c.publish("second", "1.2", 5)
	c.want("build promoted affected immediate 9.8 b14=affected; production working disputed immediate 9.8 b14=affected")
	c.build("b13", "1.3")
	if n := testapi.Value[int](c.api, "SELECT count(*) FROM alert"); n != 2 {
		t.Errorf("%d alerts after a disputed build", n)
	}
	c.is(c.act(c.developer, 2, 409, "exclude"), "code", "not_excluded")
	judged := testapi.Get(c.viewer.Do("GET", "assessments?q=CVE-2026-0001&verdict=suspected", nil, 200), "items.1.id")
	c.security.Do("POST", "assessments/"+judged+"/reviews", map[string]any{"conclusion": "not_affected", "rationale": "合成覆核"}, 202, "Idempotency-Key", rand.Text())
	c.work()
	c.want("build promoted affected immediate 9.8 b14=affected; production working cleared immediate 9.8 b14=excluded")
	c.act(c.developer, 2, 200, "exclude")
	c.want("build promoted affected immediate 9.8 b14=affected; production excluded cleared immediate 9.8 b14=excluded")
}

func TestHistoricalBuilds(t *testing.T) {
	c := start(t)
	c.publish("vendor", "1.5", 9.8)
	c.build("gone", "1.1", "historical", "true", "retirementEvidence", "合成下架單")
	c.want("")
	c.build("unknown", "1.2", "historical", "true")
	c.want("build open affected immediate 9.8 unknown=affected")
	c.deploy(false, "gone")
	c.want("build open affected immediate 9.8 unknown=affected; production open affected immediate 9.8 gone=affected")

	// Proof that a build stopped lets people close its warning.
	for _, action := range []string{"acknowledge", "start", "fix"} {
		c.act(c.owner, 1, 200, action)
	}
	c.act(c.owner, 1, 409, "verify")
	id := testapi.Value[int64](c.api, "SELECT id FROM build WHERE name='unknown'")
	c.owner.Do("PUT", fmt.Sprintf("builds/%d/retirement", id), map[string]any{"version": testapi.Value[int](c.api, "SELECT row_version FROM build WHERE id=$1", id),
		"retired": true, "evidence": "合成下架單"}, 200)
	c.act(c.owner, 1, 200, "verify")
}

func TestPeople(t *testing.T) {
	c := start(t)
	c.build("b14", "1.4")
	c.publish("vendor", "1.5", 9.8)
	stale := c.version(1)
	c.act(c.developer, 1, 200, "acknowledge")
	c.owner.Do("POST", "alerts/1/actions", map[string]any{"version": stale, "action": "start"}, 409)
	c.is(c.viewer.Do("GET", "alerts/1", nil, 200), "assignee.name", "developer")
	c.viewer.Do("GET", "alerts/1/assignees", nil, 403)
	names := c.developer.Do("GET", "alerts/1/assignees", nil, 200)
	c.is(names, "total", "3")
	assign := func(name string, status int) {
		t.Helper()
		id := testapi.Value[int64](c.api, "SELECT id FROM account WHERE name=$1", name)
		c.developer.Do("POST", "alerts/1/actions", map[string]any{"version": c.version(1), "action": "assign", "assigneeId": id}, status)
	}
	assign("viewer", 422)
	assign("other", 422)
	assign("owner", 200)
	c.act(c.developer, 1, 422, "note")
	c.developer.Do("POST", "alerts/1/actions", map[string]any{"version": c.version(1), "action": "note", "note": "等待原廠修補"}, 200)
	c.is(c.developer.Do("GET", "alerts/1/activities", nil, 200), "items.0.note", "等待原廠修補")
	c.is(c.owner.Do("GET", "alerts?mine=1", nil, 200), "total", "1")
	c.is(c.developer.Do("GET", "alerts?mine=1", nil, 200), "total", "0")
}

// Judgements and deployments that change together end in one alert.
func TestConcurrentChanges(t *testing.T) {
	c := start(t)
	c.build("b14", "1.4")
	c.publish("vendor", "1.3", 9.8)
	testdb.Exec(t, c.api.DB, "UPDATE affected_package SET spans=replace(spans::text,'1.3','1.5')::jsonb")
	testdb.Exec(t, c.api.DB, "INSERT INTO job(kind,payload) SELECT 'match',jsonb_build_object('vulnerabilities',jsonb_build_array(id)) FROM vulnerability,generate_series(1,6)")
	base := time.Now().Add(-time.Hour)
	t.Run("all", func(t *testing.T) {
		for i := range 6 {
			t.Run("", func(t *testing.T) {
				t.Parallel()
				platform.Drain(t.Context(), c.api.DB, platform.Lane{"match": matching.Match})
				c.owner.Do("POST", fmt.Sprintf("services/%d/deployments/manual", c.service), map[string]any{"environment": "production", "complete": true,
					"observedAt": base.Add(time.Duration(i) * time.Minute), "evidence": "合成", "members": []any{map[string]any{"buildId": "b14", "count": i + 1}}},
					200, "Idempotency-Key", rand.Text())
			})
		}
	})
	c.work()
	if n := testapi.Value[string](c.api, "SELECT count(*) FILTER (WHERE state='open' AND environment_id IS NOT NULL)||' '||count(*) FILTER (WHERE state='open') FROM alert"); n != "1 1" {
		t.Error("open production and all alerts:", n)
	}
}

func TestUnlistedUnknownSafety(t *testing.T) {
	c := start(t)
	c.build("b16", "1.6")
	testapi.Value[int64](c.api, `WITH s AS (INSERT INTO source(name,kind,url,trust,interval_minutes) VALUES('vendor','osv','https://vendor','A',60) RETURNING id),
 d AS (INSERT INTO document(source_id,external_id,kind) SELECT id,'CVE-2026-0001','vulnerability' FROM s RETURNING id),
 r AS (INSERT INTO document_revision(document_id,digest,title,body,url,raw) SELECT id,sha256(gen_random_uuid()::text::bytea),'合成公告','','https://vendor/1','{}' FROM d RETURNING id),
 p AS (INSERT INTO affected_package(revision_id,package_key,name,otherwise,spans)
  SELECT id,'maven/org.example/ledger','org.example/ledger','unknown',jsonb_build_array(jsonb_build_object('status','affected','from','0','before','1.5')) FROM r),
 w AS (INSERT INTO score_revision(revision_id,origin,cvss,vector,base) SELECT id,'vendor','3.1','synthetic',9.8 FROM r),
 v AS (INSERT INTO vulnerability(key) VALUES('CVE-2026-0001') RETURNING id),
 l AS (INSERT INTO document_vulnerability SELECT d.id,v.id FROM d,v),
 j AS (INSERT INTO job(kind,payload) SELECT 'match',jsonb_build_object('vulnerabilities',jsonb_build_array(id)) FROM v)
 SELECT r.id FROM r`)
	testdb.Exec(t, c.api.DB, "UPDATE document d SET revision_id=(SELECT max(id) FROM document_revision WHERE document_id=d.id)")
	c.work()
	// Unlisted unknown never creates an alert on its own.
	c.want("")

	// An existing alert must not mark an unlisted-unknown build excluded or verify-close.
	c.build("b14", "1.4")
	c.deploy(true, "b14")
	c.want("build promoted affected immediate 9.8 b14=affected; production open affected immediate 9.8 b14=affected")
	for _, action := range []string{"acknowledge", "start", "fix"} {
		c.act(c.developer, 2, 200, action)
	}
	c.deploy(true, "b16")
	c.blockers(2, "unlisted_version[b16]")
	c.is(c.act(c.developer, 2, 409, "verify"), "code", "not_proven")
}

func TestCodeUsageExclusionAndDowngradeAggregation(t *testing.T) {
	c := start(t)
	// Build with two vulnerable components: ledger (9.8, excluded via not_used/exclude)
	// and second (7.2, remaining active confirmed).
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	form.WriteField("buildId", "b-two")
	form.WriteField("version", "b-two")
	part, _ := form.CreateFormFile("file", "bom.json")
	part.Write([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"bom-ref":"app","type":"application","name":"b-two"}},
 "components":[
   {"bom-ref":"ledger","type":"library","group":"org.example","name":"ledger","version":"1.4","purl":"pkg:maven/org.example/ledger@1.4"},
   {"bom-ref":"helper","type":"library","group":"org.example","name":"helper","version":"1.0","purl":"pkg:maven/org.example/helper@1.0"}
 ],
 "dependencies":[{"ref":"app","dependsOn":["ledger","helper"]},{"ref":"ledger"},{"ref":"helper"}]}`))
	form.Close()
	c.owner.Do("POST", fmt.Sprintf("services/%d/sboms", c.service), testapi.Upload{Type: form.FormDataContentType(), Body: body.Bytes()}, 202, "Idempotency-Key", rand.Text())
	c.work()

	// Publish high-score KEV advisory for ledger and lower-score non-KEV advisory for helper under CVE-2026-0001.
	testapi.Value[int64](c.api, `WITH s AS (INSERT INTO source(name,kind,url,trust,interval_minutes) VALUES('vendor','osv','https://vendor','A',60) RETURNING id),
 d AS (INSERT INTO document(source_id,external_id,kind) SELECT id,'CVE-2026-0001','vulnerability' FROM s RETURNING id),
 r AS (INSERT INTO document_revision(document_id,digest,title,body,url,raw) SELECT id,sha256(gen_random_uuid()::text::bytea),'合成公告','','https://vendor/1','{}' FROM d RETURNING id),
 p1 AS (INSERT INTO affected_package(revision_id,package_key,name,otherwise,spans)
  SELECT id,'maven/org.example/ledger','org.example/ledger','unaffected',jsonb_build_array(jsonb_build_object('status','affected','from','0','before','1.5')) FROM r),
 p2 AS (INSERT INTO affected_package(revision_id,package_key,name,otherwise,spans)
  SELECT id,'maven/org.example/helper','org.example/helper','unaffected',jsonb_build_array(jsonb_build_object('status','affected','from','0','before','2.0')) FROM r),
 w1 AS (INSERT INTO score_revision(revision_id,package_key,origin,cvss,vector,base) SELECT id,'maven/org.example/ledger','vendor','3.1','synthetic',9.8 FROM r),
 w2 AS (INSERT INTO score_revision(revision_id,package_key,origin,cvss,vector,base) SELECT id,'maven/org.example/helper','vendor','3.1','synthetic',7.2 FROM r),
 v AS (INSERT INTO vulnerability(key) VALUES('CVE-2026-0001') RETURNING id),
 l AS (INSERT INTO document_vulnerability SELECT d.id,v.id FROM d,v),
 j AS (INSERT INTO job(kind,payload) SELECT 'match',jsonb_build_object('vulnerabilities',jsonb_build_array(id)) FROM v)
 SELECT r.id FROM r`)
	testdb.Exec(t, c.api.DB, "UPDATE document d SET revision_id=(SELECT max(id) FROM document_revision WHERE document_id=d.id)")
	c.work()
	c.deploy(true, "b-two")

	// Initially alert uses max score 9.8 and immediate urgency.
	c.want("build promoted affected immediate 9.8 b-two=affected; production open affected immediate 9.8 b-two=affected")

	// Exclude ledger via code_usage_assessment -> alert must drop ledger's 9.8 and reflect helper's 7.2/daily!
	buildID := testapi.Value[int64](c.api, "SELECT id FROM build WHERE name='b-two'")
	vulnID := testapi.Value[int64](c.api, "SELECT id FROM vulnerability WHERE key='CVE-2026-0001'")
	ledgerAssess := testapi.Value[int64](c.api, `SELECT a.id FROM assessment a JOIN component_occurrence c ON c.id=a.component_id
 WHERE a.superseded_at IS NULL AND c.name='org.example/ledger'`)
	helperAssess := testapi.Value[int64](c.api, `SELECT a.id FROM assessment a JOIN component_occurrence c ON c.id=a.component_id
 WHERE a.superseded_at IS NULL AND c.name='org.example/helper'`)

	testdb.Exec(t, c.api.DB, `INSERT INTO code_usage_assessment
 (assessment_id,build_id,vulnerability_id,package_key,verdict,reviewed_by,reviewed_at,review_conclusion,review_action,review_note)
 VALUES($1,$2,$3,'maven/org.example/ledger','not_used',1,now(),'not_used','exclude','未使用 ledger')
 ON CONFLICT (assessment_id) WHERE superseded_at IS NULL DO UPDATE
 SET verdict='not_used',failure_reason='',reviewed_by=1,reviewed_at=now(),review_conclusion='not_used',review_action='exclude',review_note='未使用 ledger'`, ledgerAssess, buildID, vulnID)
	if err := pgx.BeginFunc(t.Context(), c.api.DB, func(tx pgx.Tx) error {
		return alerts.Reconcile(t.Context(), tx, alerts.Change{Services: []int64{c.service}, Vulnerabilities: []int64{vulnID}, Builds: []int64{buildID}})
	}); err != nil {
		t.Fatal(err)
	}
	c.want("build promoted affected immediate 9.8 b-two=affected; production open affected daily 7.2 b-two=affected")

	// Downgrade helper too -> all remaining active confirmed components are downgraded -> urgency becomes watch!
	testdb.Exec(t, c.api.DB, `INSERT INTO code_usage_assessment
 (assessment_id,build_id,vulnerability_id,package_key,verdict,reviewed_by,reviewed_at,review_conclusion,review_action,review_note)
 VALUES($1,$2,$3,'maven/org.example/helper','not_used',1,now(),'not_used','downgrade','降級追蹤 helper')
 ON CONFLICT (assessment_id) WHERE superseded_at IS NULL DO UPDATE
 SET verdict='not_used',failure_reason='',reviewed_by=1,reviewed_at=now(),review_conclusion='not_used',review_action='downgrade',review_note='降級追蹤 helper'`, helperAssess, buildID, vulnID)
	if err := pgx.BeginFunc(t.Context(), c.api.DB, func(tx pgx.Tx) error {
		return alerts.Reconcile(t.Context(), tx, alerts.Change{Services: []int64{c.service}, Vulnerabilities: []int64{vulnID}, Builds: []int64{buildID}})
	}); err != nil {
		t.Fatal(err)
	}
	c.want("build promoted affected immediate 9.8 b-two=affected; production open affected watch 7.2 b-two=affected")
}

func TestAlertFiltersAndCanWork(t *testing.T) {
	c := start(t)
	c.build("b14", "1.4")
	// Before production deployment, a build alert (high, 7.5) is not auto-dispatched -> codeUsageVerdict IS NULL ('unanalyzed').
	c.publish("vendor", "1.5", 7.5)

	c.is(c.owner.Do("GET", "alerts/1", nil, 200), "canWork", "true")
	c.is(c.developer.Do("GET", "alerts/1", nil, 200), "canWork", "true")
	c.is(c.viewer.Do("GET", "alerts/1", nil, 200), "canWork", "false")
	c.is(c.security.Do("GET", "alerts/1", nil, 200), "canWork", "true")

	// Severity filtering & 422 on invalid value.
	c.is(c.viewer.Do("GET", "alerts?state=active&severity=high", nil, 200), "total", "1")
	c.is(c.viewer.Do("GET", "alerts?state=active&severity=critical", nil, 200), "total", "0")
	c.is(c.viewer.Do("GET", "alerts?state=active&severity=medium", nil, 200), "total", "0")
	c.is(c.viewer.Do("GET", "alerts?state=active&severity=low", nil, 200), "total", "0")
	c.is(c.viewer.Do("GET", "alerts?state=active&severity=unscored", nil, 200), "total", "0")
	c.viewer.Do("GET", "alerts?severity=huge", nil, 422)

	// Multi-token codeUsage filtering including 'unanalyzed' + 422 invalid.
	c.is(c.viewer.Do("GET", "alerts?state=active&codeUsage=unanalyzed", nil, 200), "total", "1")
	c.is(c.viewer.Do("GET", "alerts?state=active&codeUsage=used,possibly_used", nil, 200), "total", "0")
	c.is(c.viewer.Do("GET", "alerts?state=active&codeUsage=not_used,undetermined,pending,unanalyzed", nil, 200), "total", "1")
	c.viewer.Do("GET", "alerts?codeUsage=bogus", nil, 422)
	c.viewer.Do("GET", "alerts?codeUsage=used,bogus", nil, 422)
	c.viewer.Do("GET", "alerts?codeUsage=used,", nil, 422)

	// Deploy to production and raise to 9.8 (critical) -> auto-dispatches undetermined(missing_coordinates); then override to 'used'.
	c.deploy(true, "b14")
	c.publish("vendor", "1.5", 9.8)
	c.is(c.viewer.Do("GET", "alerts?state=active&severity=critical", nil, 200), "total", "1")
	c.is(c.viewer.Do("GET", "alerts?state=active&codeUsage=undetermined", nil, 200), "total", "1")

	assessID := testapi.Value[int64](c.api, "SELECT assessment_id FROM alert_version WHERE alert_id=2 LIMIT 1")
	buildID := testapi.Value[int64](c.api, "SELECT id FROM build WHERE name='b14'")
	vulnID := testapi.Value[int64](c.api, "SELECT id FROM vulnerability WHERE key='CVE-2026-0001'")
	testdb.Exec(c.T, c.api.DB, `INSERT INTO code_usage_assessment(assessment_id,build_id,vulnerability_id,verdict) VALUES($1,$2,$3,'used')
 ON CONFLICT (assessment_id) WHERE superseded_at IS NULL DO UPDATE SET verdict='used',failure_reason=''`, assessID, buildID, vulnID)

	c.is(c.viewer.Do("GET", "alerts?state=active&codeUsage=used,possibly_used", nil, 200), "total", "1")
	c.is(c.viewer.Do("GET", "alerts?state=active&codeUsage=unanalyzed", nil, 200), "total", "0")
}

// HP06–08 exercise the real import, match, snapshot and verification paths.
func TestRemediation(t *testing.T) {
	c := start(t)
	c.packages = []string{"ledger", "audit"}
	digest := "sha256:" + strings.Repeat("a", 64)
	fields := []string{"artifactType", "jar", "artifactDigest", digest, "repoUrl", "https://github.com/acme/payment.git", "branch", "main", "commitSha", strings.Repeat("a", 40)}
	c.build("b14", "1.4", fields...)
	c.build("b15", "1.5", fields...)
	c.publish("vendor", "1.5", 9.8)
	base := time.Now().UTC().Truncate(time.Second).Add(-24 * time.Hour)
	snapshot := func(hour, old, newCount int, name string) {
		t.Helper()
		at := base.Add(time.Duration(hour) * time.Hour)
		members := []any{}
		for build, count := range map[string]int{"b14": old, name: newCount} {
			if count > 0 {
				members = append(members, map[string]any{"buildId": build, "count": count, "artifactType": "jar", "artifactDigest": digest, "deployedAt": at.Add(-time.Minute)})
			}
		}
		c.owner.Do("POST", fmt.Sprintf("services/%d/deployments/manual", c.service), map[string]any{"environment": "production", "complete": true, "observedAt": at, "evidence": "rollout", "members": members}, 200, "Idempotency-Key", rand.Text())
	}
	state := func(want string) {
		t.Helper()
		if got := testapi.Value[string](c.api, "SELECT state||' '||standing FROM alert WHERE id=2"); got != want {
			t.Fatalf("got %s, want %s", got, want)
		}
	}
	snapshot(1, 2, 8, "b15")
	state("open affected")
	snapshot(2, 0, 10, "b15")
	state("open cleared") // Upgrade default.
	c.blockers(2, "")
	t.Setenv("AUTO_REMEDIATION", "true")
	// HP07. Change one fact at a time in a rollback-only transaction.
	for _, tc := range []struct{ code, change string }{
		{"no_exclusion", `UPDATE alert_version SET hit_ids='{}' WHERE alert_id=2 AND $1::bigint>0`},
		{"no_exclusion", `UPDATE alert_version SET hit_ids=ARRAY[hit_ids[1],-1] WHERE alert_id=2 AND $1::bigint>0`},
		{"unknown_deployment_time", `UPDATE alert_version SET last_seen=NULL WHERE alert_id=2 AND $1::bigint>0`},
		{"missing_component", `UPDATE component_occurrence SET package_key='maven/org.example/other' WHERE revision_id=$1 AND package_key='maven/org.example/audit'`},
		{"no_exclusion", `UPDATE assessment SET reason='reviewed' WHERE revision_id=$1`},
		{"no_exclusion", `UPDATE assessment SET superseded_at=now() WHERE revision_id=$1`},
		{"unlisted_version", `UPDATE assessment SET verdict='undetermined',reason='unlisted_version' WHERE revision_id=$1`},
		{"not_compared", `UPDATE sbom_revision SET matched_at=NULL WHERE id=$1`},
		{"digest_mismatch", `UPDATE build SET artifact_digest='sha256:'||repeat('b',64) WHERE revision_id=$1`},
		{"incomplete_coordinates", `UPDATE build SET commit_sha=NULL WHERE revision_id=$1`},
		{"digest_unverified", `UPDATE build SET artifact_type=NULL,artifact_digest=NULL WHERE revision_id=$1`},
		{"missing_artifact", `UPDATE deployed_version SET artifact_type=NULL,artifact_digest=NULL WHERE build_name=(SELECT name FROM build WHERE revision_id=$1)`},
		{"unknown_deployment_time", `UPDATE deployed_version SET deployed_at=observed_at-interval '1 hour' WHERE build_name=(SELECT name FROM build WHERE revision_id=$1)`},
		{"no_instances", `DELETE FROM deployed_version WHERE build_name=(SELECT name FROM build WHERE revision_id=$1)`},
		{"still_affected", `WITH extra AS (
 INSERT INTO component_occurrence(revision_id,category,kind,name,version,purl,identity,package_key,match_version,software_id)
 SELECT $1,category,kind,name,version,purl,identity,package_key,match_version,software_id FROM component_occurrence WHERE version='1.4' AND package_key='maven/org.example/ledger' RETURNING id)
 INSERT INTO assessment(revision_id,component_id,category,vulnerability_id,verdict,reason,score,digest,basis,rule_version)
 SELECT $1,extra.id,category,vulnerability_id,verdict,reason,score,digest,basis,rule_version FROM extra,assessment WHERE verdict='confirmed' LIMIT 1`},
	} {
		t.Run(tc.code, func(t *testing.T) {
			tx, err := c.api.DB.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(t.Context())
			revision := testapi.Value[int64](c.api, "SELECT revision_id FROM build WHERE name='b15'")
			if _, err := tx.Exec(t.Context(), tc.change, revision); err != nil {
				t.Fatal(err)
			}
			if err := alerts.Reconcile(t.Context(), tx, alerts.Change{Services: []int64{c.service}}); err != nil {
				t.Fatal(err)
			}
			var vuln int64
			var status string
			if err := tx.QueryRow(t.Context(), "SELECT vulnerability_id,state FROM alert WHERE id=2").Scan(&vuln, &status); err != nil {
				t.Fatal(err)
			}
			blocked, err := alerts.LoadBlockers(t.Context(), tx, c.service, vuln, 2, status)
			if err != nil || status != "open" || len(blocked) != 1 || blocked[0].Code != tc.code {
				t.Fatalf("state %s, blockers %v, err %v", status, blocked, err)
			}
		})
	}
	recheck := func() error {
		return pgx.BeginFunc(t.Context(), c.api.DB, func(tx pgx.Tx) error {
			return alerts.Reconcile(t.Context(), tx, alerts.Change{Services: []int64{c.service}})
		})
	}
	done := make(chan error, 2)
	for range 2 {
		go func() { done <- recheck() }()
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	state("fixed cleared")
	c.blockers(2, "")
	snapshot(3, 0, 10, "b15")
	snapshot(0, 10, 0, "b15")
	state("fixed cleared")
	c.notices("1 opened immediate, 2 opened immediate")
	if !testapi.Value[bool](c.api, `SELECT count(*)=1 AND min(effective_at)=$1 AND min(observed_at)=$2
 AND (SELECT count(*) FROM alert_remediation_detail WHERE (side,component_version) IN (('before','1.4'),('after','1.5')))=4
 AND (SELECT count(*) FROM alert_activity WHERE action='remediation_recorded')=1 FROM alert_remediation`, base.Add(119*time.Minute), base.Add(2*time.Hour)) {
		t.Fatal("duplicate or incomplete remediation")
	}
	snapshot(4, 10, 0, "b15")
	state("working affected")
	if testapi.Value[string](c.api, "SELECT invalid_reason FROM alert_remediation") != "still_affected" {
		t.Fatal("missing rollback reason")
	}
	c.act(c.developer, 2, 200, "fix")
	snapshot(5, 0, 10, "late")
	c.blockers(2, "no_inventory[late]")
	c.act(c.developer, 2, 409, "verify")
	c.build("late", "1.6", fields...)
	if testapi.Value[int](c.api, "SELECT count(*) FROM alert_remediation") != 2 {
		t.Fatal("missing second period")
	}
	// A replacement inventory still lists libraries but omits one of the
	// original packages. Disabling new records must not bypass verification.
	t.Setenv("AUTO_REMEDIATION", "false")
	c.packages = []string{"ledger"}
	c.build("late", "1.6", fields...)
	c.blockers(2, "missing_component[late]")
	c.act(c.developer, 2, 409, "verify")
	if testapi.Value[int](c.api, "SELECT count(*) FROM alert_remediation WHERE invalidated_at IS NOT NULL") != 2 {
		t.Fatal("stale proof survived inventory replacement")
	}
	c.packages = []string{"ledger", "audit"}
	c.build("late", "1.7", fields...)
	c.act(c.developer, 2, 200, "verify")
	snapshot(6, 10, 0, "b15")
	c.notices("1 opened immediate, 2 opened immediate, 3 opened immediate")
	c.is(c.viewer.Do("GET", "alerts/3", nil, 200), "predecessor.id", "2")
}

func TestUnverifiedDeploymentDigest(t *testing.T) {
	c := start(t)
	c.build("b14", "1.4")
	c.build("b15", "1.5")
	c.publish("vendor", "1.5", 9.8)
	c.deploy(true, "b14")
	for _, action := range []string{"acknowledge", "start", "fix"} {
		c.act(c.developer, 2, 200, action)
	}
	secret := rand.Text() + rand.Text()
	admin := c.api.Account("cdadmin", map[string]any{"roles": []string{"system_admin", "security_admin"}})
	id := admin.Create("admin/credentials", map[string]any{"name": "cd", "kind": "cd", "serviceId": c.service, "environment": "production", "secret": secret})
	digest := "sha256:" + strings.Repeat("d", 64)
	for i, member := range []map[string]any{
		{"imageDigest": digest},
		{"artifactType": "image", "artifactDigest": digest, "deployedAt": time.Now().Add(-4 * time.Hour)},
	} {
		member["buildId"], member["count"] = "b15", 10
		c.api.Root.Do("POST", fmt.Sprintf("services/%d/deployments/snapshots", c.service), map[string]any{
			"snapshotId": rand.Text(), "environment": "production", "complete": true, "observedAt": time.Now().Add(time.Duration(i-3) * time.Hour), "members": []any{member},
		}, 200, "Authorization", fmt.Sprintf("Bearer %d.%s", id, secret))
		c.blockers(2, "digest_unverified[b15]")
		c.act(c.developer, 2, 409, "verify")
	}
}
