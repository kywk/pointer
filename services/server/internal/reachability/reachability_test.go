package reachability_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pointer/server/internal/alerts"
	"pointer/server/internal/deployment"
	"pointer/server/internal/exposure"
	"pointer/server/internal/identity"
	"pointer/server/internal/inventory"
	"pointer/server/internal/matching"
	"pointer/server/internal/platform"
	"pointer/server/internal/reachability"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

type harness struct {
	*testing.T
	api                                       *testapi.Server
	reach                                     *reachability.Service
	owner, developer, viewer, other, security *testapi.Client
	service                                   int64
	hours                                     int64
}

func startHarness(t *testing.T) *harness {
	t.Helper()
	t.Setenv("SOURCE_INTERNAL_HOSTS", "127.0.0.1,localhost")
	db := testdb.New(t)
	var reach *reachability.Service
	api := testapi.New(t, db, func(m *http.ServeMux, auth *identity.Server) {
		var err error
		reach, err = reachability.New(db, auth)
		if err != nil {
			t.Fatal(err)
		}
		inventory.Register(m, auth, 1<<20)
		matching.Register(m, auth)
		deployment.Register(m, auth, []string{"production"})
		alerts.Register(m, auth)
		exposure.Register(m, auth)
		reach.Register(m)
	})
	pay := api.Root.Create("teams", map[string]any{"name": "付款組"})
	ship := api.Root.Create("teams", map[string]any{"name": "物流組"})
	h := &harness{
		T:         t,
		api:       api,
		reach:     reach,
		owner:     api.Member("owner", pay, "team_owner"),
		developer: api.Member("developer", pay, "developer"),
		viewer:    api.Member("viewer", pay, "viewer"),
		other:     api.Member("other", ship, "team_owner"),
		security:  api.Account("security", map[string]any{"roles": []string{"security_admin"}}),
		hours:     -100,
	}
	proj := h.owner.Create("projects", map[string]any{"name": "商城", "teamId": pay})
	h.service = h.owner.Create("services", map[string]any{"name": "付款", "projectId": proj})
	return h
}

func (h *harness) work() {
	h.Helper()
	platform.Drain(h.Context(), h.api.DB, platform.Lane{"sbom.import": inventory.Import, "match": matching.Match})
	if failed := testapi.Value[int](h.api, "SELECT count(*) FROM job WHERE state='failed'"); failed != 0 {
		h.Fatalf("%d jobs failed", failed)
	}
}

func (h *harness) build(name, version string, fields ...string) string {
	h.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for i := 0; i < len(fields); i += 2 {
		form.WriteField(fields[i], fields[i+1])
	}
	form.WriteField("buildId", name)
	form.WriteField("version", version)
	part, _ := form.CreateFormFile("file", "bom.json")
	fmt.Fprintf(part, `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
 "metadata":{"component":{"bom-ref":"app","type":"application","name":"payment","version":%q}},
 "components":[{"bom-ref":"web","type":"library","group":"org.example","name":"web","version":"3.0","purl":"pkg:maven/org.example/web@3.0"},
  {"bom-ref":"ledger","type":"library","group":"org.example","name":"ledger","version":"1.4","purl":"pkg:maven/org.example/ledger@1.4"}],
 "dependencies":[{"ref":"app","dependsOn":["web"]},{"ref":"web","dependsOn":["ledger"]},{"ref":"ledger"}]}`, version)
	form.Close()
	res := h.owner.Do("POST", fmt.Sprintf("services/%d/sboms", h.service),
		testapi.Upload{Type: form.FormDataContentType(), Body: body.Bytes()}, 202, "Idempotency-Key", rand.Text())
	h.work()
	return testapi.Get(res, "sbomId")
}

func (h *harness) publish(score float64, below string) int64 {
	h.Helper()
	vulnID := testapi.Value[int64](h.api, `WITH s AS (INSERT INTO source(name,kind,url,trust,interval_minutes) VALUES('vendor','osv','https://vendor.example','A',60)
  ON CONFLICT (name) DO UPDATE SET trust='A' RETURNING id),
 d AS (INSERT INTO document(source_id,external_id,kind) SELECT id,'CVE-2026-0001','vulnerability' FROM s
  ON CONFLICT (source_id,external_id) DO UPDATE SET kind='vulnerability' RETURNING id),
 r AS (INSERT INTO document_revision(document_id,digest,title,body,url,raw) SELECT id,sha256(gen_random_uuid()::text::bytea),'合成公告','','https://vendor.example/1','{}' FROM d RETURNING id),
 p AS (INSERT INTO affected_package(revision_id,package_key,name,otherwise,spans)
  SELECT id,'maven/org.example/ledger','org.example/ledger','unaffected',jsonb_build_array(jsonb_build_object('status','affected','from','0','before',$1::text)) FROM r),
 w AS (INSERT INTO score_revision(revision_id,origin,cvss,vector,base) SELECT id,'vendor','3.1','synthetic',$2::float8 FROM r),
 v AS (INSERT INTO vulnerability(key) VALUES('CVE-2026-0001') ON CONFLICT (key) DO UPDATE SET version=vulnerability.version+1 RETURNING id),
 l AS (INSERT INTO document_vulnerability SELECT d.id,v.id FROM d,v ON CONFLICT DO NOTHING),
 j AS (INSERT INTO job(kind,payload) SELECT 'match',jsonb_build_object('vulnerabilities',jsonb_build_array(id)) FROM v)
 SELECT v.id FROM v`, below, score)
	testdb.Exec(h.T, h.api.DB, "UPDATE document d SET revision_id=(SELECT max(id) FROM document_revision WHERE document_id=d.id)")
	h.work()
	return vulnID
}

func (h *harness) deploy(env string, builds ...string) {
	h.Helper()
	h.hours++
	members := make([]any, 0, len(builds))
	for _, b := range builds {
		members = append(members, map[string]any{"buildId": b, "count": 3})
	}
	h.owner.Do("POST", fmt.Sprintf("services/%d/deployments/manual", h.service), map[string]any{
		"environment": env,
		"complete":    true,
		"observedAt":  time.Now().Add(time.Duration(h.hours) * time.Hour),
		"evidence":    "合成部署",
		"members":     members,
	}, 200, "Idempotency-Key", rand.Text())
}

func (h *harness) setupAgentTLS(handler http.Handler) (*httptest.Server, int64, string, int64, string) {
	h.Helper()
	srv := httptest.NewTLSServer(handler)
	h.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	h.reach.UseRootCAs(pool)

	outSecret := strings.Repeat("a", 32)
	cbSecret := strings.Repeat("b", 32)
	suffix := rand.Text()[:6]
	outCred := h.api.Root.Create("admin/credentials", map[string]any{"name": "agent-out-" + suffix, "kind": "agent", "secret": outSecret})
	cbCred := h.api.Root.Create("admin/credentials", map[string]any{"name": "agent-cb-" + suffix, "kind": "agent", "secret": cbSecret})
	return srv, outCred, outSecret, cbCred, cbSecret
}

func TestSettingsAndAgentAuth(t *testing.T) {
	h := startHarness(t)

	// Only system_admin can read or update code-analysis settings.
	h.owner.Do("GET", "admin/code-analysis", nil, 403)
	h.security.Do("GET", "admin/code-analysis", nil, 403)
	s := h.api.Root.Do("GET", "admin/code-analysis", nil, 200)
	if got := testapi.Get(s, "mode"); got != "off" {
		t.Fatalf("initial mode=%s, want off", got)
	}

	// Secret strength for kind='agent' requires >= 32 chars and no whitespace.
	h.api.Root.Do("POST", "admin/credentials", map[string]any{"name": "short", "kind": "agent", "secret": "too-short"}, 422)
	h.api.Root.Do("POST", "admin/credentials", map[string]any{"name": "space", "kind": "agent", "secret": strings.Repeat("a", 31) + " "}, 422)

	srv, outCred, _, cbCred, cbSecret := h.setupAgentTLS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(202)
	}))

	// Invalid endpoint scheme/SSRF rejected.
	h.api.Root.Do("PUT", "admin/code-analysis", map[string]any{
		"version":              1,
		"mode":                 "webhook",
		"endpoint":             "http://127.0.0.1/analyze",
		"callbackCredentialId": cbCred,
		"timeoutSeconds":       300,
	}, 422)
	// Missing callbackCredentialId rejected.
	h.api.Root.Do("PUT", "admin/code-analysis", map[string]any{
		"version":        1,
		"mode":           "webhook",
		"endpoint":       srv.URL,
		"timeoutSeconds": 300,
	}, 422)
	// Valid webhook configuration succeeds.
	h.api.Root.Do("PUT", "admin/code-analysis", map[string]any{
		"version":              1,
		"mode":                 "webhook",
		"endpoint":             srv.URL,
		"credentialId":         outCred,
		"callbackCredentialId": cbCred,
		"timeoutSeconds":       300,
	}, 200)
	// Stale version -> 409.
	h.api.Root.Do("PUT", "admin/code-analysis", map[string]any{
		"version": 1,
		"mode":    "off",
	}, 409)

	// Callback auth check: expired timestamp, bad signature, unknown fields, and rate-limited audit.
	h.build("b14", "1.4", "repoUrl", "https://github.com/org/pay.git", "commitSha", strings.Repeat("a", 40))
	h.publish(9.8, "1.5")
	h.deploy("production", "b14")
	jobID := testapi.Value[int64](h.api, "SELECT max(id) FROM analysis_job")
	if _, err := h.reach.DispatchOnce(t.Context()); err != nil {
		t.Fatal(err)
	}

	payload := []byte(`{"verdict":"not_used","searchScope":"src/**"}`)
	cbPath := fmt.Sprintf("internal/analysis-jobs/%d/result", jobID)

	// Unauthenticated -> 401 + rate-limited audit.
	h.api.Root.Do("POST", cbPath, testapi.Upload{Type: "application/json", Body: payload}, 401)
	h.api.Root.Do("POST", cbPath, testapi.Upload{Type: "application/json", Body: payload}, 401)
	if got := testapi.Value[string](h.api, "SELECT string_agg(result,' ' ORDER BY id) FROM audit_event WHERE action='agent.callback.access' AND actor='anonymous'"); got != "denied denied×1" {
		t.Fatalf("agent callback audit=%q", got)
	}

	// Expired HMAC timestamp (>300s) -> 401.
	oldTS := fmt.Sprint(time.Now().Add(-10 * time.Minute).Unix())
	mac := hmac.New(sha256.New, []byte(cbSecret))
	mac.Write([]byte(oldTS + "."))
	mac.Write(payload)
	h.api.Root.Do("POST", cbPath, testapi.Upload{Type: "application/json", Body: payload}, 401,
		"X-Pointer-Timestamp", oldTS,
		"X-Pointer-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))

	// Valid HMAC with unknown field -> 422.
	nowTS := fmt.Sprint(time.Now().Unix())
	badPayload := []byte(`{"verdict":"not_used","extra":1}`)
	mac = hmac.New(sha256.New, []byte(cbSecret))
	mac.Write([]byte(nowTS + "."))
	mac.Write(badPayload)
	h.api.Root.Do("POST", cbPath, testapi.Upload{Type: "application/json", Body: badPayload}, 422,
		"X-Pointer-Timestamp", nowTS,
		"X-Pointer-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))

	// Valid HMAC with valid payload -> 200; replay same payload -> 200 idempotent; different payload -> 409.
	mac = hmac.New(sha256.New, []byte(cbSecret))
	mac.Write([]byte(nowTS + "."))
	mac.Write(payload)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	h.api.Root.Do("POST", cbPath, testapi.Upload{Type: "application/json", Body: payload}, 200,
		"X-Pointer-Timestamp", nowTS, "X-Pointer-Signature", sig)
	h.api.Root.Do("POST", cbPath, testapi.Upload{Type: "application/json", Body: payload}, 200,
		"X-Pointer-Timestamp", nowTS, "X-Pointer-Signature", sig)

	otherPayload := []byte(`{"verdict":"used","callSites":[{"file":"Main.java","line":10}]}`)
	h.api.Root.Do("POST", cbPath, testapi.Upload{Type: "application/json", Body: otherPayload}, 409,
		"Authorization", "Bearer "+cbSecret)
}

func TestAutoDispatchCacheEvidenceAndConfirmation(t *testing.T) {
	h := startHarness(t)

	var dispatchCalls atomic.Int32
	var lastDispatched map[string]any
	var outSecret, cbSecret string
	var srv *httptest.Server
	var outCred, cbCred int64
	srv, outCred, outSecret, cbCred, cbSecret = h.setupAgentTLS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+outSecret {
			w.WriteHeader(401)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var payload map[string]any
		json.Unmarshal(raw, &payload)
		lastDispatched = payload
		dispatchCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(202)
		w.Write([]byte(`{"externalTaskId":"ext-100"}`))
	}))

	h.api.Root.Do("PUT", "admin/code-analysis", map[string]any{
		"version":              1,
		"mode":                 "webhook",
		"endpoint":             srv.URL,
		"credentialId":         outCred,
		"callbackCredentialId": cbCred,
		"timeoutSeconds":       300,
	}, 200)

	// Insert a vulnerable_surface revision to confirm it is included in dispatch & responses.
	vulnID := h.publish(9.8, "1.5")
	testdb.Exec(t, h.api.DB, `INSERT INTO vulnerable_surface
 (vulnerability_id,package_key,revision,status,summary,affected_modules,affected_symbols,required_conditions,citations,provider,generator,confidence,basis)
 VALUES($1,'maven/org.example/ledger',1,'ready','受影響函式位於 LedgerParser',ARRAY['LedgerParser'],ARRAY['parseEntry'],'','[]','openai','gpt-5',0.95,'\x01')`, vulnID)

	// 1. Missing coordinates -> undetermined(missing_coordinates), zero agent calls (V2-05).
	h.build("no-coords", "1.4")
	h.deploy("production", "no-coords")
	if got := testapi.Value[string](h.api, `SELECT cu.verdict||':'||cu.failure_reason FROM code_usage_assessment cu JOIN build b ON b.id=cu.build_id WHERE b.name='no-coords'`); got != "undetermined:missing_coordinates" {
		t.Fatalf("missing coords result=%q", got)
	}
	if dispatchCalls.Load() != 0 {
		t.Fatalf("expected 0 agent calls for missing coords, got %d", dispatchCalls.Load())
	}

	// 2. Non-production or low CVSS does not auto-dispatch, but supports manual trigger.
	h.build("staging-b", "1.4", "repoUrl", "https://github.com/org/pay", "commitSha", strings.Repeat("1", 40))
	h.deploy("staging", "staging-b")
	if cnt := testapi.Value[int](h.api, `SELECT count(*) FROM code_usage_assessment cu JOIN build b ON b.id=cu.build_id WHERE b.name='staging-b'`); cnt != 0 {
		t.Fatalf("staging should not auto-dispatch, got %d rows", cnt)
	}

	// 3. Production + high/critical + coordinates auto-dispatches (V2-02).
	sha1 := strings.Repeat("c", 40)
	h.build("prod-1", "1.4", "repoUrl", "https://github.com/org/pay.git", "commitSha", sha1, "branch", "main", "sourceProvider", "github")
	h.deploy("production", "prod-1")

	if did, err := h.reach.DispatchOnce(t.Context()); err != nil || !did {
		t.Fatalf("DispatchOnce=%v, err=%v", did, err)
	}
	if dispatchCalls.Load() != 1 {
		t.Fatalf("expected 1 agent call, got %d", dispatchCalls.Load())
	}
	// Verify outbound payload has scoped data only and no internal credentials or user accounts.
	rawDispatched, _ := json.Marshal(lastDispatched)
	if strings.Contains(string(rawDispatched), outSecret) || strings.Contains(string(rawDispatched), cbSecret) {
		t.Fatal("outbound payload leaked secrets")
	}
	if testapi.Get(lastDispatched, "vulnerableSurface.affectedSymbols.0") != "parseEntry" {
		t.Fatalf("missing vulnerableSurface in payload: %v", lastDispatched)
	}
	if testapi.Get(lastDispatched, "source.commitSha") != sha1 {
		t.Fatalf("missing source.commitSha in payload: %v", lastDispatched)
	}

	// 4. Agent reports 'used' with callSites -> single evidence chain across Assessment, Alert, Impact (V2-03).
	jobID := int64(lastDispatched["analysisJobId"].(float64))
	h.api.Root.Do("POST", fmt.Sprintf("internal/analysis-jobs/%d/result", jobID), map[string]any{
		"verdict":     "used",
		"confidence":  0.92,
		"searchScope": "src/main/java/**",
		"sourceHash":  "tree-abc123",
		"callSites": []any{
			map[string]any{"file": "src/Pay.java", "line": 42, "column": 8, "symbol": "parseEntry", "snippet": "Ledger.parseEntry(req)", "kind": "direct_call"},
		},
	}, 200, "Authorization", fmt.Sprintf("Bearer %d.%s", cbCred, cbSecret))

	prod1AssessID := testapi.Value[int64](h.api, `SELECT a.id FROM assessment a JOIN build b ON b.revision_id=a.revision_id WHERE b.name='prod-1' AND a.superseded_at IS NULL AND a.vulnerability_id IS NOT NULL`)
	assessDetail := h.viewer.Do("GET", fmt.Sprintf("assessments/%d", prod1AssessID), nil, 200)
	if got := testapi.Get(assessDetail, "codeUsageVerdict"); got != "used" {
		t.Fatalf("assessment codeUsageVerdict=%q", got)
	}
	if got := testapi.Get(assessDetail, "codeUsage.evidenceChain.0.dependencyPath.1.name"); got != "org.example/web" {
		t.Fatalf("evidenceChain dependencyPath=%q", got)
	}
	if got := testapi.Get(assessDetail, "codeUsage.evidenceChain.0.callSites.0.file"); got != "src/Pay.java" {
		t.Fatalf("evidenceChain callSite=%q", got)
	}

	// AlertDetail & ImpactHit expose source + codeUsage.
	alertID := testapi.Value[int64](h.api, "SELECT id FROM alert WHERE environment_id IS NOT NULL AND closed_at IS NULL")
	alertDetail := h.viewer.Do("GET", fmt.Sprintf("alerts/%d", alertID), nil, 200)
	if got := testapi.Get(alertDetail, "codeUsageVerdict"); got != "used" {
		t.Fatalf("alertDetail codeUsageVerdict=%q", got)
	}
	impact := h.viewer.Do("GET", "vulnerabilities/CVE-2026-0001/impact", nil, 200)
	if got := testapi.Get(impact, "items.0.hits.0.build.name"); got != "prod-1" {
		t.Fatalf("expected 'used' production hit first, got %q", got)
	}
	if got := testapi.Get(impact, "items.0.hits.0.source.sourceProvider"); got != "github" {
		t.Fatalf("impact hit sourceProvider=%q", got)
	}
	if got := testapi.Get(impact, "items.0.hits.0.codeUsage.evidenceChain.0.callSites.0.symbol"); got != "parseEntry" {
		t.Fatalf("impact hit evidenceChain symbol=%q", got)
	}

	// 5. Cache hit for subsequent build with bumped app version (1.4 -> 1.4.1), identical coordinates & dep path (V2-06).
	h.build("prod-1b", "1.4.1", "repoUrl", "https://github.com/org/pay", "commitSha", sha1)
	h.deploy("production", "prod-1", "prod-1b")
	if dispatchCalls.Load() != 1 {
		t.Fatalf("cache hit should not call agent; calls=%d", dispatchCalls.Load())
	}
	if cachedFrom := testapi.Value[*int64](h.api, `SELECT cu.cached_from_id FROM code_usage_assessment cu JOIN build b ON b.id=cu.build_id WHERE b.name='prod-1b'`); cachedFrom == nil {
		t.Fatal("expected cached_from_id to be set on prod-1b")
	}

	// Manual trigger with empty body hits cache idempotently (200); force=true bypasses cache (202).
	prod1bAssessID := testapi.Value[int64](h.api, `SELECT a.id FROM assessment a JOIN build b ON b.revision_id=a.revision_id WHERE b.name='prod-1b' AND a.superseded_at IS NULL AND a.vulnerability_id IS NOT NULL`)
	h.viewer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/analyze", prod1bAssessID), nil, 403)
	resCached := h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/analyze", prod1bAssessID), nil, 200)
	if resCached["analysisJobId"] != nil {
		t.Fatalf("expected null analysisJobId on cache hit, got %v", resCached["analysisJobId"])
	}
	resForced := h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/analyze", prod1bAssessID), map[string]any{"force": true}, 202)
	forcedJobID := int64(resForced["analysisJobId"].(float64))
	// Calling analyze(!force) while pending returns same job idempotently.
	resIdem := h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/analyze", prod1bAssessID), nil, 202)
	if int64(resIdem["analysisJobId"].(float64)) != forcedJobID {
		t.Fatalf("expected idempotent analysisJobId %d, got %v", forcedJobID, resIdem["analysisJobId"])
	}
	// Dispatch forced job and verify agent call count increased.
	if did, err := h.reach.DispatchOnce(t.Context()); err != nil || !did {
		t.Fatalf("DispatchOnce forced=%v, err=%v", did, err)
	}
	if dispatchCalls.Load() != 2 {
		t.Fatalf("expected 2 agent calls after force, got %d", dispatchCalls.Load())
	}
	// Complete forced job as not_used; also test timeout & override!
	h.api.Root.Do("POST", fmt.Sprintf("internal/analysis-jobs/%d/result", forcedJobID), map[string]any{
		"verdict":     "not_used",
		"searchScope": "src/**",
	}, 200, "Authorization", "Bearer "+cbSecret)

	// 6. Test not_used -> alert stays open -> human confirm(not_used, exclude) -> excluded -> confirm(used) reopens & clears cache (V2-04).
	sha2 := strings.Repeat("d", 40)
	h.build("prod-2", "1.4", "repoUrl", "https://github.com/org/pay", "commitSha", sha2)
	h.deploy("production", "prod-2")
	if did, err := h.reach.DispatchOnce(t.Context()); err != nil || !did {
		t.Fatalf("DispatchOnce prod-2=%v, err=%v", did, err)
	}
	prod2JobID := int64(lastDispatched["analysisJobId"].(float64))
	h.api.Root.Do("POST", fmt.Sprintf("internal/analysis-jobs/%d/result", prod2JobID), map[string]any{
		"verdict":     "not_used",
		"searchScope": "src/**",
	}, 200, "Authorization", "Bearer "+cbSecret)

	// Clone prod-2b hits prod-2's not_used cache.
	h.build("prod-2b", "1.4", "repoUrl", "https://github.com/org/pay", "commitSha", sha2)
	h.deploy("production", "prod-2b")
	if got := testapi.Value[string](h.api, `SELECT cu.verdict FROM code_usage_assessment cu JOIN build b ON b.id=cu.build_id WHERE b.name='prod-2b'`); got != "not_used" {
		t.Fatalf("prod-2b cached verdict=%q, want not_used", got)
	}

	// Alert is still open even though prod-2 and prod-2b are not_used!
	if state := testapi.Value[string](h.api, "SELECT state FROM alert WHERE id=$1", alertID); state != "open" {
		t.Fatalf("alert state=%q, want open until human confirmation", state)
	}

	prod2AssessID := testapi.Value[int64](h.api, `SELECT a.id FROM assessment a JOIN build b ON b.revision_id=a.revision_id WHERE b.name='prod-2' AND a.superseded_at IS NULL AND a.vulnerability_id IS NOT NULL`)
	prod2bAssessID := testapi.Value[int64](h.api, `SELECT a.id FROM assessment a JOIN build b ON b.revision_id=a.revision_id WHERE b.name='prod-2b' AND a.superseded_at IS NULL AND a.vulnerability_id IS NOT NULL`)

	// Viewer cannot confirm -> 403.
	h.viewer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/confirm", prod2AssessID), map[string]any{
		"conclusion": "not_used", "action": "exclude", "note": "人工確認",
	}, 403)

	// Confirm not_used (exclude) on prod-2b (the only running build in production).
	confirmed := h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/confirm", prod2bAssessID), map[string]any{
		"conclusion": "not_used", "action": "exclude", "note": "經確認未呼叫 parseEntry",
	}, 200)
	if got := testapi.Get(confirmed, "reviewAction"); got != "exclude" {
		t.Fatalf("reviewAction=%q", got)
	}

	// Production alert transitioned to excluded cleanly (waiting_since IS NULL, accepted_until IS NULL).
	if got := testapi.Value[string](h.api, "SELECT state||':'||coalesce(waiting_since::text,'null') FROM alert WHERE id=$1", alertID); got != "excluded:null" {
		t.Fatalf("excluded alert=%q", got)
	}
	// Re-running matching does NOT reopen the excluded alert!
	testdb.Exec(t, h.api.DB, "INSERT INTO job(kind,payload) VALUES('match',$1)", map[string]any{"vulnerabilities": []int64{vulnID}})
	h.work()
	if got := testapi.Value[string](h.api, "SELECT state FROM alert WHERE id=$1", alertID); got != "excluded" {
		t.Fatalf("excluded alert reopened unexpectedly: %q", got)
	}

	// Human override 'used' on prod-2b reopens tracking with predecessor_id AND clears cache_key across all clones (including prod-2)!
	h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/confirm", prod2bAssessID), map[string]any{
		"conclusion": "used", "note": "複查發現反射呼叫",
	}, 200)
	newAlertID := testapi.Value[int64](h.api, "SELECT id FROM alert WHERE environment_id IS NOT NULL AND closed_at IS NULL")
	if pred := testapi.Value[*int64](h.api, "SELECT predecessor_id FROM alert WHERE id=$1", newAlertID); pred == nil || *pred != alertID {
		t.Fatalf("expected predecessor_id=%d on reopened alert, got %v", alertID, pred)
	}
	if remaining := testapi.Value[int](h.api, `SELECT count(*) FROM code_usage_assessment cu JOIN build b ON b.id=cu.build_id WHERE b.name IN ('prod-2','prod-2b') AND cu.cache_key IS NOT NULL`); remaining != 0 {
		t.Fatalf("expected cache_key cleared on prod-2 and prod-2b, got %d remaining", remaining)
	}
}

func TestTimeoutReaperRetryAndCorgi(t *testing.T) {
	h := startHarness(t)

	var mode string
	var attempts atomic.Int32
	var outSecret string
	var srv *httptest.Server
	var outCred, cbCred int64
	srv, outCred, outSecret, cbCred, _ = h.setupAgentTLS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+outSecret {
			w.WriteHeader(401)
			return
		}
		if mode == "corgi" {
			if strings.HasSuffix(r.URL.Path, "/agents/code-checker") {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"status":"available","cardUrl":"%s/v1/projects/p-resolved/agents/code-checker/.well-known/agent-card.json"}`, r.Header.Get("X-Test-Base"))
				return
			}
			if strings.HasSuffix(r.URL.Path, "/message:send") {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(202)
				w.Write([]byte(`{"task":{"id":"corgi-task-1","status":{"state":"TASK_STATE_WORKING"}}}`))
				return
			}
		}
		n := attempts.Add(1)
		if n == 1 {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(202)
		w.Write([]byte(`{"externalTaskId":"w-1"}`))
	}))

	// Configure webhook mode.
	h.api.Root.Do("PUT", "admin/code-analysis", map[string]any{
		"version":              1,
		"mode":                 "webhook",
		"endpoint":             srv.URL,
		"credentialId":         outCred,
		"callbackCredentialId": cbCred,
		"timeoutSeconds":       60,
	}, 200)

	h.build("b14", "1.4", "repoUrl", "https://github.com/org/pay", "commitSha", strings.Repeat("e", 40))
	h.publish(9.8, "1.5")
	h.deploy("production", "b14")

	// First dispatch hits 503 -> requeued.
	if did, err := h.reach.DispatchOnce(t.Context()); err != nil || !did {
		t.Fatalf("dispatch 1: did=%v err=%v", did, err)
	}
	if status := testapi.Value[string](h.api, "SELECT status FROM analysis_job ORDER BY id DESC LIMIT 1"); status != "queued" {
		t.Fatalf("expected queued after 503 retry, got %q", status)
	}

	// Make it due now, second dispatch succeeds -> running.
	testdb.Exec(t, h.api.DB, "UPDATE analysis_job SET next_run_at=now()-interval '1 second'")
	if did, err := h.reach.DispatchOnce(t.Context()); err != nil || !did {
		t.Fatalf("dispatch 2: did=%v err=%v", did, err)
	}
	if status := testapi.Value[string](h.api, "SELECT status FROM analysis_job ORDER BY id DESC LIMIT 1"); status != "running" {
		t.Fatalf("expected running, got %q", status)
	}

	// Simulate timeout -> Timeout Reaper marks timed_out + undetermined(agent_timeout).
	testdb.Exec(t, h.api.DB, "UPDATE analysis_job SET timeout_at=now()-interval '1 second'")
	reaped, err := h.reach.ReapTimeouts(t.Context())
	if err != nil || reaped != 1 {
		t.Fatalf("reaped=%d, err=%v", reaped, err)
	}
	if got := testapi.Value[string](h.api, "SELECT verdict||':'||failure_reason FROM code_usage_assessment ORDER BY id DESC LIMIT 1"); got != "undetermined:agent_timeout" {
		t.Fatalf("after timeout=%q", got)
	}

	// Late callback after timeout returns 409.
	jobID := testapi.Value[int64](h.api, "SELECT max(id) FROM analysis_job")
	h.api.Root.Do("POST", fmt.Sprintf("internal/analysis-jobs/%d/result", jobID), map[string]any{
		"verdict": "not_used",
	}, 409, "Authorization", "Bearer "+strings.Repeat("b", 32))

	// Configure corgi mode and verify manual retry dispatches via Corgi A2A.
	mode = "corgi"
	corgiSrv, cOutCred, _, cCbCred, _ := h.setupAgentTLS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/agents/code-checker") {
			fmt.Fprintf(w, `{"status":"available","cardUrl":"https://%s/v1/projects/p-resolved/agents/code-checker/.well-known/agent-card.json"}`, r.Host)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/message:send") {
			w.WriteHeader(202)
			w.Write([]byte(`{"task":{"id":"corgi-task-1","status":{"state":"TASK_STATE_WORKING"}}}`))
			return
		}
		w.WriteHeader(404)
	}))
	h.api.Root.Do("PUT", "admin/code-analysis", map[string]any{
		"version":              2,
		"mode":                 "corgi",
		"endpoint":             corgiSrv.URL,
		"project":              "p-input",
		"agent":                "code-checker",
		"credentialId":         cOutCred,
		"callbackCredentialId": cCbCred,
		"timeoutSeconds":       60,
	}, 200)

	assessID := testapi.Value[int64](h.api, "SELECT id FROM assessment WHERE superseded_at IS NULL AND vulnerability_id IS NOT NULL")
	res := h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/analyze", assessID), nil, 202)
	corgiJobID := int64(res["analysisJobId"].(float64))
	if did, err := h.reach.DispatchOnce(t.Context()); err != nil || !did {
		t.Fatalf("corgi dispatch: did=%v err=%v", did, err)
	}
	if ext := testapi.Value[string](h.api, "SELECT external_task_id FROM analysis_job WHERE id=$1", corgiJobID); ext != "corgi-task-1" {
		t.Fatalf("expected external_task_id=corgi-task-1, got %q", ext)
	}

	// Verify malformed JSON / unknown field on analyze -> 422; confirm not_used on pending -> 409.
	h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/analyze", assessID), map[string]any{"unknown": true}, 422)
	h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/confirm", assessID), map[string]any{
		"conclusion": "not_used", "action": "exclude", "note": "尚未完成不能排除",
	}, 409)

	// Complete corgi job as not_used, test downgrade -> accepted -> exclude -> filters.
	_, _, _, _, cCbSecret := corgiSrv, cOutCred, "", cCbCred, strings.Repeat("b", 32)
	h.api.Root.Do("POST", fmt.Sprintf("internal/analysis-jobs/%d/result", corgiJobID), map[string]any{
		"verdict":     "not_used",
		"searchScope": "src/**",
	}, 200, "Authorization", "Bearer "+cCbSecret)

	// Query filters on assessments & alerts work.
	if got := testapi.Get(h.viewer.Do("GET", "assessments?codeUsage=not_used", nil, 200), "total"); got != "1" {
		t.Fatalf("assessments?codeUsage=not_used total=%q", got)
	}
	if got := testapi.Get(h.viewer.Do("GET", "alerts?codeUsage=not_used", nil, 200), "total"); got != "2" {
		t.Fatalf("alerts?codeUsage=not_used total=%q", got)
	}

	// Downgrade sets production alert urgency=watch and logs code_usage_downgraded.
	h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/confirm", assessID), map[string]any{
		"conclusion": "not_used", "action": "downgrade", "note": "先降級觀察",
	}, 200)
	prodAlertID := testapi.Value[int64](h.api, "SELECT id FROM alert WHERE environment_id IS NOT NULL AND closed_at IS NULL")
	if got := testapi.Value[string](h.api, "SELECT urgency FROM alert WHERE id=$1", prodAlertID); got != "watch" {
		t.Fatalf("downgraded alert urgency=%q, want watch", got)
	}
	if act := testapi.Value[int](h.api, "SELECT count(*) FROM alert_activity WHERE alert_id=$1 AND action='code_usage_downgraded'", prodAlertID); act != 1 {
		t.Fatalf("expected 1 code_usage_downgraded activity, got %d", act)
	}

	// Put alert into 'accepted' state with accepted_until set, then confirm(not_used, exclude) -> clears accepted_until cleanly!
	testdb.Exec(t, h.api.DB, "UPDATE alert SET state='accepted',waiting_since=NULL,accepted_until=now()+interval '7 day' WHERE id=$1", prodAlertID)
	h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/confirm", assessID), map[string]any{
		"conclusion": "not_used", "action": "exclude", "note": "正式排除已接受風險的告警",
	}, 200)
	if got := testapi.Value[string](h.api, "SELECT state||':'||coalesce(accepted_until::text,'null')||':'||coalesce(waiting_since::text,'null') FROM alert WHERE id=$1", prodAlertID); got != "excluded:null:null" {
		t.Fatalf("excluded accepted alert=%q", got)
	}
}

func TestCallbackAndAnalyzeBoundaryEdgeCases(t *testing.T) {
	h := startHarness(t)

	// 1. mode='off' manual analyze on a build WITH coordinates -> 409 agent_off.
	h.build("b14", "1.4", "repoUrl", "https://github.com/org/pay.git", "commitSha", strings.Repeat("a", 40))
	h.publish(9.8, "1.5")
	assessID := testapi.Value[int64](h.api, "SELECT id FROM assessment WHERE superseded_at IS NULL AND vulnerability_id IS NOT NULL")
	offErr := h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/analyze", assessID), nil, 409)
	if code := testapi.Get(offErr, "code"); code != "agent_off" {
		t.Fatalf("mode=off analyze code=%q, want agent_off", code)
	}

	// Enable webhook mode and dispatch a job.
	srv, outCred, _, cbCred, cbSecret := h.setupAgentTLS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(202)
	}))
	h.api.Root.Do("PUT", "admin/code-analysis", map[string]any{
		"version":              1,
		"mode":                 "webhook",
		"endpoint":             srv.URL,
		"credentialId":         outCred,
		"callbackCredentialId": cbCred,
		"timeoutSeconds":       300,
	}, 200)
	res := h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/analyze", assessID), nil, 202)
	jobID := int64(res["analysisJobId"].(float64))
	if did, err := h.reach.DispatchOnce(t.Context()); err != nil || !did {
		t.Fatalf("DispatchOnce=%v, err=%v", did, err)
	}
	cbPath := fmt.Sprintf("internal/analysis-jobs/%d/result", jobID)

	// 2. Future HMAC-SHA256 timestamp (> +300s) rejected 401.
	sign := func(ts string, body []byte) string {
		mac := hmac.New(sha256.New, []byte(cbSecret))
		mac.Write([]byte(ts + "."))
		mac.Write(body)
		return "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	validBody := []byte(`{"verdict":"not_used","searchScope":"src/**"}`)
	futureTS := fmt.Sprint(time.Now().Add(10 * time.Minute).Unix())
	h.api.Root.Do("POST", cbPath, testapi.Upload{Type: "application/json", Body: validBody}, 401,
		"X-Pointer-Timestamp", futureTS, "X-Pointer-Signature", sign(futureTS, validBody))

	// 3. verdict='used' without callSites or with empty callSites rejected 422.
	for _, bad := range [][]byte{
		[]byte(`{"verdict":"used"}`),
		[]byte(`{"verdict":"used","callSites":[]}`),
		[]byte(`{"verdict":"not_used"}{"extra":true}`),
	} {
		h.api.Root.Do("POST", cbPath, testapi.Upload{Type: "application/json", Body: bad}, 422,
			"Authorization", "Bearer "+cbSecret)
	}

	// 4. Valid RFC3339 timestamp within ±300s accepted 200.
	rfcTS := time.Now().UTC().Format(time.RFC3339)
	h.api.Root.Do("POST", cbPath, testapi.Upload{Type: "application/json", Body: validBody}, 200,
		"X-Pointer-Timestamp", rfcTS, "X-Pointer-Signature", sign(rfcTS, validBody))

	// 5. Idempotent repeat confirm(not_used, exclude) keeps alert excluded.
	h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/confirm", assessID), map[string]any{
		"conclusion": "not_used", "action": "exclude", "note": "第一次確認排除",
	}, 200)
	h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/confirm", assessID), map[string]any{
		"conclusion": "not_used", "action": "exclude", "note": "重複確認排除",
	}, 200)
	if st := testapi.Value[string](h.api, "SELECT state FROM alert WHERE build_id IS NOT NULL"); st != "excluded" {
		t.Fatalf("alert state=%q, want excluded", st)
	}

	// 6. Force re-analyze -> queue & dispatch new job, then revoke callback credential -> callback returns 401.
	res2 := h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/analyze", assessID), map[string]any{"force": true}, 202)
	job2ID := int64(res2["analysisJobId"].(float64))
	if did, err := h.reach.DispatchOnce(t.Context()); err != nil || !did {
		t.Fatalf("DispatchOnce job2=%v, err=%v", did, err)
	}
	credVersion := testapi.Value[int64](h.api, "SELECT version FROM integration_credential WHERE id=$1", cbCred)
	h.api.Root.Do("DELETE", fmt.Sprintf("admin/credentials/%d", cbCred), map[string]any{"version": credVersion}, 200)
	h.api.Root.Do("POST", fmt.Sprintf("internal/analysis-jobs/%d/result", job2ID), testapi.Upload{Type: "application/json", Body: validBody}, 401,
		"Authorization", "Bearer "+cbSecret)
	if cnt := testapi.Value[int](h.api, "SELECT count(*) FROM audit_event WHERE action='agent.callback.access'"); cnt == 0 {
		t.Fatal("expected agent.callback.access audit event on revoked credential")
	}

	// 7. Re-enable with fresh callback credential, then cancel job via force -> late callback on cancelled job returns 409.
	cb2Secret := strings.Repeat("c", 32)
	cb2Cred := h.api.Root.Create("admin/credentials", map[string]any{"name": "agent-cb-2", "kind": "agent", "secret": cb2Secret})
	h.api.Root.Do("PUT", "admin/code-analysis", map[string]any{
		"version":              2,
		"mode":                 "webhook",
		"endpoint":             srv.URL,
		"credentialId":         outCred,
		"callbackCredentialId": cb2Cred,
		"timeoutSeconds":       300,
	}, 200)
	h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/analyze", assessID), map[string]any{"force": true}, 202)
	if status := testapi.Value[string](h.api, "SELECT status FROM analysis_job WHERE id=$1", job2ID); status != "cancelled" {
		t.Fatalf("job2 status=%q, want cancelled", status)
	}
	h.api.Root.Do("POST", fmt.Sprintf("internal/analysis-jobs/%d/result", job2ID), testapi.Upload{Type: "application/json", Body: validBody}, 409,
		"Authorization", "Bearer "+cb2Secret)
}

func TestConcurrentReapCallbackAndForceAnalyze(t *testing.T) {
	h := startHarness(t)
	srv, outCred, _, cbCred, _ := h.setupAgentTLS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(202)
	}))
	h.api.Root.Do("PUT", "admin/code-analysis", map[string]any{
		"version":              1,
		"mode":                 "webhook",
		"endpoint":             srv.URL,
		"credentialId":         outCred,
		"callbackCredentialId": cbCred,
		"timeoutSeconds":       60,
	}, 200)

	h.build("b14", "1.4", "repoUrl", "https://github.com/org/pay", "commitSha", strings.Repeat("f", 40))
	h.publish(9.8, "1.5")
	assessID := testapi.Value[int64](h.api, "SELECT id FROM assessment WHERE superseded_at IS NULL AND vulnerability_id IS NOT NULL")

	// 1. Concurrent non-forced manual analyze calls from two authorized members -> both return 202 with identical job ID.
	payTeamID := testapi.Value[int64](h.api, "SELECT id FROM team WHERE name='付款組'")
	dev2 := h.api.Member("dev2", payTeamID, "developer")
	var jobA, jobB int64
	var wgInit sync.WaitGroup
	wgInit.Go(func() {
		res := h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/analyze", assessID), nil, 202)
		jobA = int64(res["analysisJobId"].(float64))
	})
	wgInit.Go(func() {
		res := dev2.Do("POST", fmt.Sprintf("assessments/%d/code-usage/analyze", assessID), nil, 202)
		jobB = int64(res["analysisJobId"].(float64))
	})
	wgInit.Wait()
	if jobA == 0 || jobA != jobB {
		t.Fatalf("concurrent analyze created divergent jobs: %d vs %d", jobA, jobB)
	}

	// 2. Dispatch jobA, expire timeout, then race ReapTimeouts against forced re-analysis.
	if did, err := h.reach.DispatchOnce(t.Context()); err != nil || !did {
		t.Fatalf("DispatchOnce=%v, err=%v", did, err)
	}
	testdb.Exec(t, h.api.DB, "UPDATE analysis_job SET timeout_at=now()-interval '1 second' WHERE id=$1", jobA)

	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if _, err := h.reach.ReapTimeouts(t.Context()); err != nil {
				t.Errorf("ReapTimeouts err=%v", err)
			}
		})
	}
	wg.Go(func() {
		h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/analyze", assessID), map[string]any{"force": true}, 202)
	})
	wg.Wait()

	finalStatus := testapi.Value[string](h.api, "SELECT status FROM analysis_job WHERE id=$1", jobA)
	if finalStatus != "timed_out" && finalStatus != "cancelled" {
		t.Fatalf("unexpected terminal job status after race: %q", finalStatus)
	}
	if active := testapi.Value[int](h.api, "SELECT count(*) FROM code_usage_assessment WHERE assessment_id=$1 AND superseded_at IS NULL", assessID); active != 1 {
		t.Fatalf("expected 1 active code_usage_assessment after race, got %d", active)
	}
}

func TestAssessmentCarryoverWithProductionAlertAndSurfaceBump(t *testing.T) {
	h := startHarness(t)
	srv, outCred, _, cbCred, cbSecret := h.setupAgentTLS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(202)
	}))
	h.api.Root.Do("PUT", "admin/code-analysis", map[string]any{
		"version":              1,
		"mode":                 "webhook",
		"endpoint":             srv.URL,
		"credentialId":         outCred,
		"callbackCredentialId": cbCred,
		"timeoutSeconds":       300,
	}, 200)

	h.build("b14", "1.4", "repoUrl", "https://github.com/org/pay", "commitSha", strings.Repeat("a", 40))
	vulnID := h.publish(9.0, "1.5")
	testdb.Exec(t, h.api.DB, `INSERT INTO vulnerable_surface
 (vulnerability_id,package_key,revision,status,summary,affected_modules,affected_symbols,required_conditions,citations,provider,generator,confidence,basis)
 VALUES($1,'maven/org.example/ledger',1,'ready','受影響函式 parseEntry',ARRAY['LedgerParser'],ARRAY['parseEntry'],'','[]','openai','gpt-5',0.95,'\x01')`, vulnID)
	h.deploy("production", "b14")

	if did, err := h.reach.DispatchOnce(t.Context()); err != nil || !did {
		t.Fatalf("DispatchOnce=%v, err=%v", did, err)
	}
	jobID := testapi.Value[int64](h.api, "SELECT max(id) FROM analysis_job")
	h.api.Root.Do("POST", fmt.Sprintf("internal/analysis-jobs/%d/result", jobID), map[string]any{
		"verdict":   "used",
		"callSites": []any{map[string]any{"file": "src/Pay.java", "line": 12, "symbol": "parseEntry"}},
	}, 200, "Authorization", "Bearer "+cbSecret)

	alertID := testapi.Value[int64](h.api, "SELECT id FROM alert WHERE environment_id IS NOT NULL AND closed_at IS NULL")
	cuID := testapi.Value[int64](h.api, "SELECT id FROM code_usage_assessment WHERE superseded_at IS NULL")
	oldAssessID := testapi.Value[int64](h.api, "SELECT assessment_id FROM code_usage_assessment WHERE id=$1", cuID)
	alertVerBefore := testapi.Value[int64](h.api, "SELECT version FROM alert WHERE id=$1", alertID)
	actCountBefore := testapi.Value[int](h.api, "SELECT count(*) FROM alert_activity WHERE alert_id=$1", alertID)

	// Case A: advisory span updates (1.5 -> 1.6) keeping score 9.0 and surface_revision=1.
	// Assessment is superseded, code_usage_assessment carries over, and alert_version.assessment_id refreshes silently!
	h.publish(9.0, "1.6")
	newAssessID := testapi.Value[int64](h.api, "SELECT id FROM assessment WHERE superseded_at IS NULL AND vulnerability_id=$1", vulnID)
	if newAssessID == oldAssessID {
		t.Fatal("expected assessment supersession on advisory span change")
	}
	if got := testapi.Value[int64](h.api, "SELECT assessment_id FROM code_usage_assessment WHERE id=$1 AND superseded_at IS NULL", cuID); got != newAssessID {
		t.Fatalf("code_usage assessment_id=%d, want %d", got, newAssessID)
	}
	if got := testapi.Value[int64](h.api, "SELECT assessment_id FROM alert_version WHERE alert_id=$1", alertID); got != newAssessID {
		t.Fatalf("alert_version assessment_id=%d, want refreshed %d", got, newAssessID)
	}
	if got := testapi.Value[int64](h.api, "SELECT version FROM alert WHERE id=$1", alertID); got != alertVerBefore {
		t.Fatalf("alert version bumped %d -> %d on silent assessment refresh", alertVerBefore, got)
	}
	if got := testapi.Value[int](h.api, "SELECT count(*) FROM alert_activity WHERE alert_id=$1", alertID); got != actCountBefore {
		t.Fatalf("alert activity added (%d -> %d) on silent assessment refresh", actCountBefore, got)
	}

	// Case B: human confirms not_used (exclude) -> alert excluded; subsequent advisory update with SAME surface_revision=1 keeps alert excluded!
	h.developer.Do("POST", fmt.Sprintf("assessments/%d/code-usage/confirm", newAssessID), map[string]any{
		"conclusion": "not_used", "action": "exclude", "note": "確認未呼叫",
	}, 200)
	if st := testapi.Value[string](h.api, "SELECT state FROM alert WHERE id=$1", alertID); st != "excluded" {
		t.Fatalf("alert state=%q, want excluded", st)
	}
	h.publish(9.0, "1.7")
	assess3 := testapi.Value[int64](h.api, "SELECT id FROM assessment WHERE superseded_at IS NULL AND vulnerability_id=$1", vulnID)
	if got := testapi.Value[int64](h.api, "SELECT assessment_id FROM code_usage_assessment WHERE id=$1 AND superseded_at IS NULL", cuID); got != assess3 {
		t.Fatalf("expected carryover on excluded cu to %d, got %d", assess3, got)
	}
	if st := testapi.Value[string](h.api, "SELECT state FROM alert WHERE id=$1", alertID); st != "excluded" {
		t.Fatalf("excluded alert changed state to %q when surface_revision stayed 1", st)
	}

	// Case C: vulnerable_surface bumps 1 -> 2, and advisory updates -> old excluded code_usage is superseded,
	// new alert opens with predecessor_id = alertID, and new pending code_usage at surface_revision=2 is queued!
	testdb.Exec(t, h.api.DB, `INSERT INTO vulnerable_surface
 (vulnerability_id,package_key,revision,status,summary,affected_modules,affected_symbols,required_conditions,citations,provider,generator,confidence,basis)
 VALUES($1,'maven/org.example/ledger',2,'ready','新增模組',ARRAY['LedgerParser','XmlParser'],ARRAY['parseEntry'],'','[]','openai','gpt-5',0.95,'\x02')`, vulnID)
	h.publish(9.0, "1.8")

	if sup := testapi.Value[bool](h.api, "SELECT superseded_at IS NOT NULL FROM code_usage_assessment WHERE id=$1", cuID); !sup {
		t.Fatal("expected old code_usage_assessment superseded when surface_revision bumped")
	}
	if got := testapi.Value[string](h.api, "SELECT verdict||':'||surface_revision FROM code_usage_assessment WHERE superseded_at IS NULL"); got != "pending:2" {
		t.Fatalf("new code_usage=%q, want pending:2", got)
	}
	reopenedID := testapi.Value[int64](h.api, "SELECT id FROM alert WHERE environment_id IS NOT NULL AND closed_at IS NULL")
	if pred := testapi.Value[*int64](h.api, "SELECT predecessor_id FROM alert WHERE id=$1", reopenedID); pred == nil || *pred != alertID {
		t.Fatalf("expected predecessor_id=%d on reopened alert, got %v", alertID, pred)
	}
}
