package matching

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"

	"pointer/server/internal/coordinate"
	"pointer/server/internal/identity"
	"pointer/server/internal/inventory"
	"pointer/server/internal/overview"
	"pointer/server/internal/platform"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

const ledgerKey = "maven/org.example/ledger"

// company is one test installation with a payment and a shipping team.
type company struct {
	*testing.T
	api                            *testapi.Server
	owner, reader, other, security *testapi.Client
	service                        int64
}

func start(t *testing.T) *company {
	db := testdb.New(t)
	api := testapi.New(t, db, func(m *http.ServeMux, auth *identity.Server) {
		inventory.Register(m, auth, 1<<20)
		Register(m, auth)
		overview.Register(m, auth)
	})
	pay := api.Root.Create("teams", map[string]any{"name": "付款組"})
	ship := api.Root.Create("teams", map[string]any{"name": "物流組"})
	c := &company{T: t, api: api, owner: api.Member("owner", pay, "team_owner"), reader: api.Member("reader", pay, "viewer"),
		other: api.Member("other", ship, "team_owner"), security: api.Account("security", map[string]any{"roles": []string{"security_admin"}})}
	project := c.owner.Create("projects", map[string]any{"name": "商城", "teamId": pay})
	c.service = c.owner.Create("services", map[string]any{"name": "付款", "projectId": project})
	return c
}

func (c *company) work() {
	c.Helper()
	platform.Drain(c.Context(), c.api.DB, platform.Lane{"sbom.import": inventory.Import, "match": Match})
	if failed := testapi.Value[int](c.api, "SELECT count(*) FROM job WHERE state='failed'"); failed != 0 {
		c.Fatalf("%d jobs failed", failed)
	}
}

// build imports an inventory whose ledger, reached through web, has the version.
func (c *company) build(version string, fields ...string) string {
	c.Helper()
	ledger := fmt.Sprintf(`"version":%q,"purl":"pkg:maven/org.example/ledger@%s"`, version, version)
	if version == "" {
		ledger = `"purl":"pkg:maven/org.example/ledger"`
	}
	file := fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
 "metadata":{"component":{"bom-ref":"app","type":"application","name":"payment","version":"1"}},
 "components":[{"bom-ref":"web","type":"library","group":"org.example","name":"web","version":"3","purl":"pkg:maven/org.example/web@3"},
  {"bom-ref":"ledger","type":"library","group":"org.example","name":"ledger",%s},
  {"bom-ref":"npm","type":"library","name":"ledger","version":"1.4","purl":"pkg:npm/ledger@1.4"}],
 "dependencies":[{"ref":"app","dependsOn":["web","npm"]},{"ref":"web","dependsOn":["ledger"]},{"ref":"ledger"},{"ref":"npm"}]}`, ledger)
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for i, name := 0, "b"+version; i <= len(fields); i += 2 {
		if i == len(fields) {
			form.WriteField("buildId", name)
			form.WriteField("version", version+"x")
			break
		}
		form.WriteField(fields[i], fields[i+1])
	}
	part, _ := form.CreateFormFile("file", "bom.json")
	part.Write([]byte(file))
	form.Close()
	return testapi.Get(c.owner.Do("POST", fmt.Sprintf("services/%d/sboms", c.service),
		testapi.Upload{Type: form.FormDataContentType(), Body: body.Bytes()}, 202, "Idempotency-Key", rand.Text()), "sbomId")
}

type advisory struct {
	source, trust, kind string
	spans               []coordinate.Span
	base                float64
	withdrawn           bool
}

// publish stores a new revision the way a download does and queues matching.
func (c *company) publish(a advisory) int64 {
	c.Helper()
	if a.kind == "" {
		a.kind = "vulnerability"
	}
	spans, _ := json.Marshal(a.spans)
	return testapi.Value[int64](c.api, `WITH s AS (INSERT INTO source(name,kind,url,trust,interval_minutes) VALUES($1,'osv','https://'||$1,$2,60)
  ON CONFLICT (name) DO UPDATE SET trust=excluded.trust RETURNING id),
 d AS (INSERT INTO document(source_id,external_id,kind) SELECT id,'CVE-2026-0001',$3 FROM s ON CONFLICT (source_id,external_id) DO UPDATE SET kind=excluded.kind RETURNING id),
 r AS (INSERT INTO document_revision(document_id,digest,title,body,url,withdrawn,raw) SELECT id,sha256(gen_random_uuid()::text::bytea),'合成公告','','https://'||$1||'/1',$6,'{}' FROM d RETURNING id),
 p AS (INSERT INTO affected_package(revision_id,package_key,name,otherwise,spans) SELECT id,$7,'org.example/ledger','unaffected',$4 FROM r WHERE $4<>'null'::jsonb),
 w AS (INSERT INTO score_revision(revision_id,origin,cvss,vector,base) SELECT id,$1,'3.1','synthetic',$5::float8 FROM r WHERE $5>0),
 v AS (INSERT INTO vulnerability(key) VALUES('CVE-2026-0001') ON CONFLICT (key) DO UPDATE SET version=vulnerability.version+1 RETURNING id),
 l AS (INSERT INTO document_vulnerability SELECT d.id,v.id FROM d,v ON CONFLICT DO NOTHING),
 j AS (INSERT INTO job(kind,payload) SELECT 'match',jsonb_build_object('vulnerabilities',jsonb_build_array(id)) FROM v)
 SELECT r.id FROM r`, a.source, a.trust, a.kind, spans, a.base, a.withdrawn, ledgerKey)
}

func (c *company) current() {
	c.Helper()
	testdb.Exec(c.T, c.api.DB, "UPDATE document d SET revision_id=(SELECT max(id) FROM document_revision WHERE document_id=d.id)")
}

// verdicts summarizes the current judgements about the vulnerability.
func (c *company) verdicts() string {
	c.Helper()
	return testapi.Value[string](c.api, `SELECT coalesce(string_agg(concat_ws(' ',b.name,a.verdict,a.reason,a.urgency,a.score),', ' ORDER BY b.name,c.package_key),'')
 FROM assessment a JOIN build b ON b.revision_id=a.revision_id JOIN component_occurrence c ON c.id=a.component_id
 WHERE a.superseded_at IS NULL AND a.vulnerability_id IS NOT NULL`)
}

func (c *company) want(verdicts string) {
	c.Helper()
	if got := c.verdicts(); got != verdicts {
		c.Fatalf("got  %s\nwant %s", got, verdicts)
	}
}

func (c *company) rows() int {
	return testapi.Value[int](c.api, "SELECT count(*) FROM assessment WHERE vulnerability_id IS NOT NULL")
}

func TestBothOrdersAgree(t *testing.T) {
	facts := []func(*company){
		func(c *company) { c.build("1.4") },
		func(c *company) { c.build("1.5") },
		func(c *company) {
			c.publish(advisory{source: "vendor", trust: "A", spans: below("1.5"), base: 9.8})
			c.current()
		},
	}
	var results []string
	for _, order := range [][]int{{0, 1, 2}, {2, 0, 1}} {
		c := start(t)
		for _, i := range order {
			facts[i](c)
			c.work()
		}
		results = append(results, c.verdicts())
		if rows := c.rows(); rows != 2 {
			t.Errorf("order %v wrote %d judgements", order, rows)
		}
	}
	want := "b1.4 confirmed version_in_range immediate 9.8, b1.5 not_affected version_fixed none"
	if results[0] != want || results[1] != want {
		t.Errorf("inventory first: %s\nadvisory first: %s\nwant %s", results[0], results[1], want)
	}
}

func TestRevisionsReplaceJudgements(t *testing.T) {
	c := start(t)
	c.build("1.4")
	c.build("1.5")
	c.publish(advisory{source: "vendor", trust: "A", spans: below("1.5"), base: 8.9})
	c.current()
	c.work()
	c.want("b1.4 confirmed version_in_range daily 8.9, b1.5 not_affected version_fixed none")

	// Replaying a job that saw older facts changes nothing.
	testdb.Exec(t, c.api.DB, "INSERT INTO job(kind,payload) SELECT kind,payload FROM job WHERE kind='match'")
	c.work()
	if rows := c.rows(); rows != 2 {
		t.Fatalf("a replay left %d judgements", rows)
	}

	// Only the matched version becomes urgent when the score rises.
	c.publish(advisory{source: "vendor", trust: "A", spans: below("1.5"), base: 9.0})
	c.current()
	c.work()
	c.want("b1.4 confirmed version_in_range immediate 9.0, b1.5 not_affected version_fixed none")

	// An unreviewed source and a withdrawn advisory prove nothing.
	c.publish(advisory{source: "blog", trust: "C", spans: below("1.1"), base: 10})
	c.current()
	c.work()
	c.want("b1.4 confirmed version_in_range immediate 9.0, b1.5 not_affected version_fixed none")
	c.publish(advisory{source: "blog", trust: "B", spans: below("1.1"), base: 10})
	c.current()
	c.work()
	c.want("b1.4 suspected source_conflict none 9.0, b1.5 not_affected version_fixed none")
	c.publish(advisory{source: "blog", trust: "B", spans: below("1.1"), withdrawn: true})
	c.current()
	c.work()
	c.want("b1.4 confirmed version_in_range immediate 9.0, b1.5 not_affected version_fixed none")

	c.publish(advisory{source: "vendor", trust: "A", spans: below("1.5"), withdrawn: true})
	c.current()
	c.work()
	c.want("")
	if left := testapi.Value[int](c.api, "SELECT count(*) FROM assessment WHERE closed_reason='no_longer_stated'"); left != 2 {
		t.Errorf("%d judgements closed after the withdrawal", left)
	}
}

func TestKEVAndMissingData(t *testing.T) {
	c := start(t)
	c.build("1.4")
	c.build("", "historical", "true")
	c.publish(advisory{source: "vendor", trust: "A", spans: below("1.5")})
	c.publish(advisory{source: "kev", trust: "A", kind: "kev"})
	c.current()
	c.work()
	c.want("b suspected missing_version none, b1.4 confirmed version_in_range immediate")
	gaps := testapi.Value[string](c.api, "SELECT string_agg(DISTINCT category||' '||reason,', ' ORDER BY category||' '||reason) FROM assessment WHERE verdict='undetermined'")
	if gaps != "base_image not_listed, os not_listed, runtime not_listed" {
		t.Errorf("gaps: %s", gaps)
	}
	testdb.Exec(t, c.api.DB, "UPDATE affected_package SET otherwise='unknown'")
	c.build("1.6")
	c.work()
	unlisted := c.reader.Do("GET", "assessments?verdict=undetermined&reason=unlisted_version", nil, 200)
	if got := testapi.Get(unlisted, "total"); got != "1" {
		t.Errorf("unlisted_version total is %s, want 1", got)
	}
	if got := testapi.Get(unlisted, "items.0.reason"); got != "unlisted_version" {
		t.Errorf("unlisted_version reason is %s", got)
	}
}

func TestNewInventoryReplacesOldOne(t *testing.T) {
	c := start(t)
	c.publish(advisory{source: "vendor", trust: "A", spans: below("1.5"), base: 7.5})
	c.current()
	c.build("1.4")
	c.work()
	testdb.Exec(t, c.api.DB, "UPDATE build SET name='b1.6',version='1.6x'")
	c.build("1.6")
	c.work()
	c.want("b1.6 not_affected version_fixed none")
	list := c.reader.Do("GET", "assessments?verdict=confirmed", nil, 200)
	if total := testapi.Get(list, "total"); total != "0" {
		t.Errorf("%s judgements of the replaced inventory are still listed", total)
	}
}

func TestAssessmentRoutes(t *testing.T) {
	c := start(t)
	sbom := c.build("1.4")
	c.publish(advisory{source: "vendor", trust: "A", spans: below("1.5"), base: 9.8})
	c.publish(advisory{source: "second", trust: "B", spans: below("1.3"), base: 5})
	c.current()
	c.work()
	expect := func(value any, path, want string) {
		t.Helper()
		if got := testapi.Get(value, path); got != want {
			t.Errorf("%s is %s, want %s", path, got, want)
		}
	}
	list := c.reader.Do("GET", "assessments?q=cve-2026-0001", nil, 200)
	expect(list, "total", "1")
	expect(list, "items.0.verdict", suspected)
	expect(list, "items.0.disputed", "true")
	id := testapi.Get(list, "items.0.id")
	testdb.Exec(t, c.api.DB, `INSERT INTO vulnerability_alias(alias,vulnerability_id) SELECT 'GHSA-aaaa-bbbb-cccc',id FROM vulnerability WHERE key='CVE-2026-0001'`)
	expect(c.reader.Do("GET", "assessments?q=ghsa-AAAA-bbbb-cccc", nil, 200), "total", "1")
	expect(c.reader.Do("GET", "assessments?q=LeDg&verdict=suspected", nil, 200), "items.0.id", id)
	expect(c.reader.Do("GET", "assessments?q=%25", nil, 200), "total", "0")
	expect(c.other.Do("GET", "assessments?q=ledger", nil, 200), "total", "0")
	path := "assessments/" + id
	item := c.reader.Do("GET", path, nil, 200)
	expect(item, "sbomId", sbom)
	expect(item, "component.purl", "pkg:maven/org.example/ledger@1.4")
	expect(item, "paths.0.1.name", "org.example/web")
	expect(item, "evidence.0.span.before", "1.5")
	expect(item, "evidence.0.document.trust", "A")
	expect(item, "scores.0.base", "9.8")
	expect(item, "canWork", "false")
	expect(c.owner.Do("GET", path, nil, 200), "canWork", "true")
	payTeamID := testapi.Value[int64](c.api, "SELECT id FROM team WHERE name='付款組'")
	dev := c.api.Member("dev", payTeamID, "developer")
	expect(dev.Do("GET", path, nil, 200), "canWork", "true")
	expect(c.security.Do("GET", path, nil, 200), "canWork", "true")
	expect(c.reader.Do("GET", "assessments?q=cve-2026-0001&codeUsage=unanalyzed", nil, 200), "total", "1")
	expect(c.reader.Do("GET", "assessments?q=cve-2026-0001&codeUsage=used,unanalyzed", nil, 200), "total", "1")
	expect(c.reader.Do("GET", "assessments?codeUsage=unanalyzed", nil, 200), "total", "4")
	expect(c.reader.Do("GET", "assessments?codeUsage=used,possibly_used", nil, 200), "total", "0")
	c.reader.Do("GET", "assessments?codeUsage=bogus", nil, 422)
	c.reader.Do("GET", "assessments?codeUsage=used,", nil, 422)

	for _, client := range []*testapi.Client{c.other, c.api.Root} {
		expect(client.Do("GET", "assessments", nil, 200), "total", "0")
		client.Do("GET", path, nil, 404)
	}
	answer := map[string]any{"conclusion": confirmed, "rationale": "比對供應商程式碼後確認包含受影響函式"}
	c.owner.Do("POST", path+"/reviews", answer, 403, "Idempotency-Key", rand.Text())
	c.api.Root.Do("POST", path+"/reviews", answer, 403, "Idempotency-Key", rand.Text())
	c.security.Do("POST", path+"/reviews", map[string]any{"conclusion": "suspected", "rationale": "x"}, 422, "Idempotency-Key", rand.Text())
	c.security.Do("POST", path+"/reviews", map[string]any{"conclusion": confirmed, "rationale": " "}, 422, "Idempotency-Key", rand.Text())
	c.security.Do("POST", path+"/reviews", answer, 422)
	c.security.Do("POST", path+"/reviews", answer, 202, "Idempotency-Key", "review-once")
	c.security.Do("POST", path+"/reviews", answer, 202, "Idempotency-Key", "review-once")
	c.work()
	c.want("b1.4 confirmed reviewed immediate 9.8")
	if reviews := testapi.Value[int](c.api, "SELECT count(*) FROM assessment_review"); reviews != 1 {
		t.Errorf("%d reviews", reviews)
	}
	c.security.Do("POST", path+"/reviews", answer, 409, "Idempotency-Key", rand.Text())
	next := testapi.Get(c.reader.Do("GET", "assessments", nil, 200), "items.0.id")
	item = c.reader.Do("GET", "assessments?verdict=confirmed", nil, 200)
	expect(item, "items.0.reason", "reviewed")
	item = c.reader.Do("GET", path, nil, 200)
	expect(item, "current", "false")
	expect(item, "closedReason", "replaced")
	if next == id {
		t.Error("the list still names the replaced judgement")
	}

	// The review covers the same version in another build of the service.
	testdb.Exec(t, c.api.DB, "UPDATE build SET name='older',version='older'")
	c.build("1.4")
	c.work()
	c.want("b1.4 confirmed reviewed immediate 9.8, older confirmed reviewed immediate 9.8")

	// One answer can cover several judgements, all of them or none.
	ids := testapi.Value[[]int64](c.api, "SELECT array_agg(id ORDER BY id) FROM assessment WHERE superseded_at IS NULL AND vulnerability_id IS NOT NULL")
	several := map[string]any{"assessmentIds": append(ids, 999999), "conclusion": "not_affected", "rationale": "合成批次覆核"}
	c.security.Do("POST", "assessments/reviews", several, 404, "Idempotency-Key", rand.Text())
	several["assessmentIds"] = ids
	c.owner.Do("POST", "assessments/reviews", several, 403, "Idempotency-Key", rand.Text())
	c.security.Do("POST", "assessments/reviews", several, 202, "Idempotency-Key", rand.Text())
	c.work()
	c.want("b1.4 not_affected reviewed none, older not_affected reviewed none")

	// New facts about the version reopen the question.
	c.publish(advisory{source: "second", trust: "B", spans: below("1.2"), base: 5})
	c.current()
	c.work()
	if got := c.verdicts(); strings.Contains(got, "reviewed") {
		t.Errorf("the review survived a changed range: %s", got)
	}

	// Exemption needs the historical label and proof that the build stopped.
	exempt := func(want string) {
		t.Helper()
		expect(c.reader.Do("GET", "assessments?verdict=suspected", nil, 200), "items.0.exempt", want)
	}
	exempt("false")
	testdb.Exec(t, c.api.DB, "UPDATE build SET historical=true")
	exempt("false")
	testdb.Exec(t, c.api.DB, "UPDATE build SET retired_at=now(),retired_by=1,retirement_evidence='合成下架單'")
	exempt("true")
}

func TestGatherScopesInventoryButNotAdvisory(t *testing.T) {
	c := start(t)
	c.build("1.4")
	c.build("1.5")
	published := c.publish(advisory{source: "vendor", trust: "A", spans: below("1.5"), base: 9})
	c.current()
	c.work()
	id := testapi.Value[int64](c.api, "SELECT id FROM vulnerability WHERE key='CVE-2026-0001'")
	revision := testapi.Value[int64](c.api, "SELECT revision_id FROM build WHERE name='b1.4'")
	tx, err := c.api.DB.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context())
	for _, rev := range []int64{revision, 0} {
		want := 1
		if rev == 0 {
			want = 2
		}
		f, err := gather(t.Context(), tx, []int64{id}, rev)
		if err != nil {
			t.Fatal(err)
		}
		if statements := f.statements[id]; len(statements) != 1 || statements[0].Revision != published {
			t.Fatalf("revision %d: statements %v", rev, statements)
		}
		if scores := f.scores[id]; len(scores) != 1 || scores[0].Revision != published || scores[0].Base != 9 {
			t.Fatalf("revision %d: scores %v", rev, scores)
		}
		if len(f.pairs) != want || len(f.current) != want {
			t.Fatalf("revision %d: pairs %v, current %v", rev, f.pairs, f.current)
		}
		if rev != 0 && f.components[f.pairs[0].component].Revision != rev {
			t.Fatal("selected another inventory")
		}
	}
}

func TestAssessmentSupersessionCarryoverAndCancel(t *testing.T) {
	c := start(t)
	c.build("1.4")
	c.publish(advisory{source: "vendor", trust: "A", spans: below("1.5"), base: 8.9})
	c.current()
	c.work()

	oldAssessID := testapi.Value[int64](c.api, `SELECT a.id FROM assessment a JOIN build b ON b.revision_id=a.revision_id WHERE b.name='b1.4' AND a.superseded_at IS NULL AND a.vulnerability_id IS NOT NULL`)
	buildID := testapi.Value[int64](c.api, `SELECT id FROM build WHERE name='b1.4'`)
	vulnID := testapi.Value[int64](c.api, `SELECT id FROM vulnerability WHERE key='CVE-2026-0001'`)

	// Seed a code_usage_assessment (with human review) and an active analysis_job on oldAssessID.
	cuID := testapi.Value[int64](c.api, `INSERT INTO code_usage_assessment
 (assessment_id,build_id,vulnerability_id,package_key,surface_revision,verdict,reviewed_by,reviewed_at,review_conclusion,review_action,review_note)
 VALUES($1,$2,$3,$4,1,'not_used',1,now(),'not_used','downgrade','未使用') RETURNING id`,
		oldAssessID, buildID, vulnID, ledgerKey)
	testdb.Exec(t, c.api.DB, `INSERT INTO vulnerable_surface
 (vulnerability_id,package_key,revision,status,summary,provider,basis)
 VALUES($1,$2,1,'ready','摘要','openai','\x01')`, vulnID, ledgerKey)
	jobID := testapi.Value[int64](c.api, `INSERT INTO analysis_job(code_usage_id,status) VALUES($1,'running') RETURNING id`, cuID)

	// Score changes 8.9 -> 9.0 while surface_revision stays 1 -> carryover re-links code_usage_assessment to new assessment!
	c.publish(advisory{source: "vendor", trust: "A", spans: below("1.5"), base: 9.0})
	c.current()
	c.work()

	newAssessID := testapi.Value[int64](c.api, `SELECT a.id FROM assessment a JOIN build b ON b.revision_id=a.revision_id WHERE b.name='b1.4' AND a.superseded_at IS NULL AND a.vulnerability_id IS NOT NULL`)
	if newAssessID == oldAssessID {
		t.Fatal("expected new assessment id after score change")
	}
	linkedAssessID := testapi.Value[int64](c.api, `SELECT assessment_id FROM code_usage_assessment WHERE id=$1 AND superseded_at IS NULL`, cuID)
	if linkedAssessID != newAssessID {
		t.Fatalf("expected code_usage_assessment carried over to %d, got %d", newAssessID, linkedAssessID)
	}

	// Surface revision changes 1 -> 2, and score changes 9.0 -> 9.1 -> old code_usage superseded & job cancelled!
	testdb.Exec(t, c.api.DB, `INSERT INTO vulnerable_surface
 (vulnerability_id,package_key,revision,status,summary,provider,basis)
 VALUES($1,$2,2,'ready','新摘要','openai','\x02')`, vulnID, ledgerKey)
	c.publish(advisory{source: "vendor", trust: "A", spans: below("1.5"), base: 9.1})
	c.current()
	c.work()

	if sup := testapi.Value[bool](c.api, `SELECT superseded_at IS NOT NULL FROM code_usage_assessment WHERE id=$1`, cuID); !sup {
		t.Fatal("expected old code_usage_assessment superseded on surface revision change")
	}
	if status := testapi.Value[string](c.api, `SELECT status FROM analysis_job WHERE id=$1`, jobID); status != "cancelled" {
		t.Fatalf("expected active job cancelled on supersession, got %q", status)
	}

	// Withdrawal (no_longer_stated) also supersedes active code_usage_assessment and cancels active job.
	latestAssessID := testapi.Value[int64](c.api, `SELECT a.id FROM assessment a JOIN build b ON b.revision_id=a.revision_id WHERE b.name='b1.4' AND a.superseded_at IS NULL AND a.vulnerability_id IS NOT NULL`)
	cu2 := testapi.Value[int64](c.api, `INSERT INTO code_usage_assessment
 (assessment_id,build_id,vulnerability_id,package_key,surface_revision,verdict)
 VALUES($1,$2,$3,$4,2,'pending') RETURNING id`, latestAssessID, buildID, vulnID, ledgerKey)
	job2 := testapi.Value[int64](c.api, `INSERT INTO analysis_job(code_usage_id,status) VALUES($1,'queued') RETURNING id`, cu2)
	c.publish(advisory{source: "vendor", trust: "A", spans: below("1.5"), withdrawn: true})
	c.current()
	c.work()
	if sup := testapi.Value[bool](c.api, `SELECT superseded_at IS NOT NULL FROM code_usage_assessment WHERE id=$1`, cu2); !sup {
		t.Fatal("expected code_usage_assessment superseded on withdrawal")
	}
	if status := testapi.Value[string](c.api, `SELECT status FROM analysis_job WHERE id=$1`, job2); status != "cancelled" {
		t.Fatalf("expected job cancelled on withdrawal, got %q", status)
	}
}
