package reachability_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

func (h *harness) buildCustom(serviceID int64, client *testapi.Client, name, version, bomJSON string, fields ...string) string {
	h.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for i := 0; i < len(fields); i += 2 {
		form.WriteField(fields[i], fields[i+1])
	}
	form.WriteField("buildId", name)
	form.WriteField("version", version)
	part, _ := form.CreateFormFile("file", "bom.json")
	part.Write([]byte(bomJSON))
	form.Close()
	res := client.Do("POST", fmt.Sprintf("services/%d/sboms", serviceID),
		testapi.Upload{Type: form.FormDataContentType(), Body: body.Bytes()}, 202, "Idempotency-Key", rand.Text())
	h.work()
	return testapi.Get(res, "sbomId")
}

func (h *harness) publishAdvisory(key string, score *float64, cvss string, kev bool, otherwise, below string) int64 {
	h.Helper()
	var scoreExpr any
	if score != nil {
		scoreExpr = *score
	}
	vulnID := testapi.Value[int64](h.api, `WITH s AS (INSERT INTO source(name,kind,url,trust,interval_minutes) VALUES('vendor','osv','https://vendor.example','A',60)
  ON CONFLICT (name) DO UPDATE SET trust='A' RETURNING id),
 d AS (INSERT INTO document(source_id,external_id,kind) SELECT id,$1,'vulnerability' FROM s
  ON CONFLICT (source_id,external_id) DO UPDATE SET kind='vulnerability' RETURNING id),
 r AS (INSERT INTO document_revision(document_id,digest,title,body,url,raw)
  SELECT id,sha256(gen_random_uuid()::text::bytea),$1||' title','Advisory body for '||$1,'https://vendor.example/'||$1,'{}' FROM d RETURNING id),
 p AS (INSERT INTO affected_package(revision_id,package_key,name,otherwise,spans)
  SELECT id,'maven/org.example/ledger','org.example/ledger',$2,jsonb_build_array(jsonb_build_object('status','affected','from','0','before',$3::text)) FROM r),
 w AS (INSERT INTO score_revision(revision_id,origin,cvss,vector,base)
  SELECT id,'vendor',$4,'synthetic',$5::float8 FROM r WHERE $5::float8 IS NOT NULL),
 v AS (INSERT INTO vulnerability(key) VALUES($1) ON CONFLICT (key) DO UPDATE SET version=vulnerability.version+1 RETURNING id),
 l AS (INSERT INTO document_vulnerability SELECT d.id,v.id FROM d,v ON CONFLICT DO NOTHING)
 SELECT v.id FROM v`, key, otherwise, below, cvss, scoreExpr)
	if kev {
		testdb.Exec(h.T, h.api.DB, `WITH ks AS (INSERT INTO source(name,kind,url,trust,interval_minutes) VALUES('cisa-kev','kev','https://kev.example','A',60)
  ON CONFLICT (name) DO UPDATE SET trust='A' RETURNING id),
 kd AS (INSERT INTO document(source_id,external_id,kind) SELECT id,$1,'kev' FROM ks
  ON CONFLICT (source_id,external_id) DO UPDATE SET kind='kev' RETURNING id),
 kr AS (INSERT INTO document_revision(document_id,digest,title,body,url,raw)
  SELECT id,sha256(gen_random_uuid()::text::bytea),'KEV '||$1,'','https://kev.example/'||$1,'{}' FROM kd RETURNING id, document_id),
 kl AS (INSERT INTO document_vulnerability SELECT kd.id,$2 FROM kd ON CONFLICT DO NOTHING)
 UPDATE document d SET revision_id=kr.id FROM kr WHERE d.id=kr.document_id`, key, vulnID)
	}
	testdb.Exec(h.T, h.api.DB, "UPDATE document d SET revision_id=(SELECT max(id) FROM document_revision WHERE document_id=d.id)")
	testdb.Exec(h.T, h.api.DB, "INSERT INTO job(kind,payload) VALUES('match',jsonb_build_object('vulnerabilities',jsonb_build_array($1::bigint)))", vulnID)
	h.work()
	return vulnID
}

func standardLedgerBOM(version string) string {
	return fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
 "metadata":{"component":{"bom-ref":"app","type":"application","name":"payment","version":%q}},
 "components":[{"bom-ref":"web","type":"library","group":"org.example","name":"web","version":"3.0","purl":"pkg:maven/org.example/web@3.0"},
  {"bom-ref":"ledger","type":"library","group":"org.example","name":"ledger","version":%q,"purl":"pkg:maven/org.example/ledger@%s"}],
 "dependencies":[{"ref":"app","dependsOn":["web"]},{"ref":"web","dependsOn":["ledger"]},{"ref":"ledger"}]}`, version, version, version)
}

func TestVEXAuthAndValidation(t *testing.T) {
	h := startHarness(t)

	// Create another team's service + build, plus a second service owned by the same team.
	otherProj := h.other.Create("projects", map[string]any{"name": "倉儲", "teamId": testapi.Value[int64](h.api, "SELECT id FROM team WHERE name='物流組'")})
	otherSvc := h.other.Create("services", map[string]any{"name": "出貨", "projectId": otherProj})
	h.buildCustom(otherSvc, h.other, "ship-1.0", "1.0", standardLedgerBOM("1.4"))
	otherBuildID := testapi.Value[int64](h.api, "SELECT max(id) FROM build WHERE service_id=$1", otherSvc)

	sameProj := testapi.Value[int64](h.api, "SELECT project_id FROM service WHERE id=$1", h.service)
	siblingSvc := h.owner.Create("services", map[string]any{"name": "對帳", "projectId": sameProj})
	h.buildCustom(siblingSvc, h.owner, "recon-1.0", "1.0", standardLedgerBOM("1.4"))
	siblingBuildID := testapi.Value[int64](h.api, "SELECT max(id) FROM build WHERE service_id=$1", siblingSvc)

	// 401 unauthenticated.
	visitor := h.api.Visitor()
	visitor.Do("GET", fmt.Sprintf("services/%d/vex", h.service), nil, 401)

	// 404 for non-member team, system_admin without membership, non-existent service, and foreign/sibling buildId.
	h.other.Do("GET", fmt.Sprintf("services/%d/vex", h.service), nil, 404)
	h.api.Root.Do("GET", fmt.Sprintf("services/%d/vex", h.service), nil, 404)
	h.owner.Do("GET", "services/999999/vex", nil, 404)
	h.owner.Do("GET", fmt.Sprintf("services/%d/vex?buildId=%d", h.service, otherBuildID), nil, 404)
	h.owner.Do("GET", fmt.Sprintf("services/%d/vex?buildId=%d", h.service, siblingBuildID), nil, 404)

	// 422 for invalid format or buildId.
	h.owner.Do("GET", fmt.Sprintf("services/%d/vex?format=spdx", h.service), nil, 422)
	h.owner.Do("GET", fmt.Sprintf("services/%d/vex?format=", h.service), nil, 422)
	h.owner.Do("GET", fmt.Sprintf("services/%d/vex?buildId=0", h.service), nil, 422)
	h.owner.Do("GET", fmt.Sprintf("services/%d/vex?buildId=-5", h.service), nil, 422)
	h.owner.Do("GET", fmt.Sprintf("services/%d/vex?buildId=abc", h.service), nil, 422)
	h.owner.Do("GET", fmt.Sprintf("services/%d/vex?buildId=", h.service), nil, 422)

	// Empty / clean service produces valid empty arrays & attachment headers for all authorized members (OpenVEX & CycloneDX).
	for _, cl := range []*testapi.Client{h.owner, h.developer, h.viewer, h.security} {
		hdr, body := cl.DoRaw("GET", fmt.Sprintf("services/%d/vex", h.service), nil, 200)
		if ct := hdr.Get("Content-Type"); ct != "application/json; charset=utf-8" {
			t.Fatalf("Content-Type=%q", ct)
		}
		if cd := hdr.Get("Content-Disposition"); cd != fmt.Sprintf(`attachment; filename="pointer-service-%d-openvex.json"`, h.service) {
			t.Fatalf("Content-Disposition=%q", cd)
		}
		if hdr.Get("X-Content-Type-Options") != "nosniff" || hdr.Get("Cache-Control") != "no-store" {
			t.Fatalf("security headers missing: %v", hdr)
		}
		var doc map[string]any
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		if doc["@context"] != "https://openvex.dev/ns/v0.2.0" {
			t.Fatalf("unexpected @context: %v", doc["@context"])
		}
		stmts, ok := doc["statements"].([]any)
		if !ok || len(stmts) != 0 {
			t.Fatalf("expected empty statements array, got %T %v", doc["statements"], doc["statements"])
		}
	}
	_, emptyCdxBody := h.owner.DoRaw("GET", fmt.Sprintf("services/%d/vex?format=cyclonedx", h.service), nil, 200)
	var emptyCdx map[string]any
	if err := json.Unmarshal(emptyCdxBody, &emptyCdx); err != nil {
		t.Fatal(err)
	}
	if emptyVulns, ok := emptyCdx["vulnerabilities"].([]any); !ok || len(emptyVulns) != 0 {
		t.Fatalf("expected empty CycloneDX vulnerabilities on clean service, got %T %v", emptyCdx["vulnerabilities"], emptyCdx["vulnerabilities"])
	}

	// Build without ready SBOM returns empty CycloneDX 1.6 VEX.
	testdb.Exec(h.T, h.api.DB, "INSERT INTO build(service_id,name,version) VALUES($1,'unready','0.1')", h.service)
	unreadyID := testapi.Value[int64](h.api, "SELECT id FROM build WHERE service_id=$1 AND name='unready'", h.service)
	hdr, body := h.owner.DoRaw("GET", fmt.Sprintf("services/%d/vex?format=cyclonedx&buildId=%d", h.service, unreadyID), nil, 200)
	if cd := hdr.Get("Content-Disposition"); cd != fmt.Sprintf(`attachment; filename="pointer-service-%d-cyclonedx-vex.json"`, h.service) {
		t.Fatalf("Content-Disposition=%q", cd)
	}
	var cdx map[string]any
	if err := json.Unmarshal(body, &cdx); err != nil {
		t.Fatal(err)
	}
	if cdx["bomFormat"] != "CycloneDX" || cdx["specVersion"] != "1.6" {
		t.Fatalf("unexpected CycloneDX header: %v", cdx)
	}
	if ok, _ := regexp.MatchString(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`, fmt.Sprint(cdx["serialNumber"])); !ok {
		t.Fatalf("invalid serialNumber: %v", cdx["serialNumber"])
	}
	vulns, ok := cdx["vulnerabilities"].([]any)
	if !ok || len(vulns) != 0 {
		t.Fatalf("expected empty vulnerabilities array, got %T %v", cdx["vulnerabilities"], cdx["vulnerabilities"])
	}
}

func TestVEXSafetyPrecedenceAndOverride(t *testing.T) {
	h := startHarness(t)

	const secretToken = "super-secret-agent-token-1234567890"
	const secretSnippet = "const dbPassword = \"ULTRA_SECRET_SNIPPET\""
	const secretRepo = "https://git.internal.example/secret-org/pay.git"
	const secretEndpoint = "https://127.0.0.1:9443/internal-agent"
	const ownerEmail = "owner-private@example.invalid"
	const secEmail = "security-private@example.invalid"
	_ = secretEndpoint

	testdb.Exec(h.T, h.api.DB, "UPDATE account SET email=$1 WHERE name='owner'", ownerEmail)
	testdb.Exec(h.T, h.api.DB, "UPDATE account SET email=$1 WHERE name='security'", secEmail)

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

	// Build 1: deployed, with coordinates (for stage-2 tests).
	h.buildCustom(h.service, h.owner, "b-used", "1.4", standardLedgerBOM("1.4"),
		"repoUrl", secretRepo, "commitSha", strings.Repeat("a", 40))
	// Build 2: deployed, with coordinates (for unreviewed not_used & downgrade & exclude).
	h.buildCustom(h.service, h.owner, "b-notused", "1.4", standardLedgerBOM("1.4"),
		"repoUrl", secretRepo, "commitSha", strings.Repeat("b", 40))
	// Build 3: deployed, missing coordinates -> undetermined(missing_coordinates).
	h.buildCustom(h.service, h.owner, "b-nocoords", "1.4", standardLedgerBOM("1.4"))
	// Build 4: deployed, version 1.6 -> stage-1 deterministic not_affected.
	h.buildCustom(h.service, h.owner, "b-safe", "1.6", standardLedgerBOM("1.6"))
	// Build 5: deployed, version 2.0 -> unlisted_version (unknown) when advisory otherwise='unknown'.
	h.buildCustom(h.service, h.owner, "b-unlisted", "2.0", standardLedgerBOM("2.0"))
	// Build 6: deployed, version 1.3 -> stage-1 human assessment_review not_affected.
	h.buildCustom(h.service, h.owner, "b-s1review", "1.3", standardLedgerBOM("1.3"))
	// Build 7: deployed, version 1.4 -> AI possibly_used.
	h.buildCustom(h.service, h.owner, "b-possibly", "1.4", standardLedgerBOM("1.4"),
		"repoUrl", secretRepo, "commitSha", strings.Repeat("c", 40))

	score98 := 9.8
	h.publishAdvisory("CVE-2026-1001", &score98, "3.1", true, "unaffected", "1.5")
	score75 := 7.5
	h.publishAdvisory("CVE-2026-1002", &score75, "3.1", false, "unknown", "1.5")
	score55 := 5.5
	suspVulnID := h.publishAdvisory("CVE-2026-1003", &score55, "3.0", false, "unaffected", "1.0")
	testdb.Exec(h.T, h.api.DB, `UPDATE assessment SET verdict='suspected', reason='version_ambiguous', urgency='none'
 WHERE revision_id=(SELECT revision_id FROM build WHERE service_id=$1 AND name='b-used')
   AND vulnerability_id=$2 AND superseded_at IS NULL`, h.service, suspVulnID)

	// Deploy builds so PlanForChange processes them.
	h.deploy("production", "b-used", "b-notused", "b-possibly", "b-nocoords", "b-safe", "b-unlisted", "b-s1review")

	// Lookup build & assessment IDs for CVE-2026-1001.
	findAssessment := func(buildName, vulnKey string) (int64, int64) {
		var aid, bid int64
		err := h.api.DB.QueryRow(t.Context(), `SELECT a.id, b.id
 FROM build b
 JOIN assessment a ON a.revision_id=b.revision_id AND a.superseded_at IS NULL
 JOIN vulnerability v ON v.id=a.vulnerability_id
 WHERE b.service_id=$1 AND b.name=$2 AND v.key=$3`, h.service, buildName, vulnKey).Scan(&aid, &bid)
		if err != nil {
			t.Fatalf("findAssessment(%s, %s): %v", buildName, vulnKey, err)
		}
		return aid, bid
	}

	aidUsed, bidUsed := findAssessment("b-used", "CVE-2026-1001")
	aidNotUsed, bidNotUsed := findAssessment("b-notused", "CVE-2026-1001")
	aidPossibly, bidPossibly := findAssessment("b-possibly", "CVE-2026-1001")
	aidNoCoords, bidNoCoords := findAssessment("b-nocoords", "CVE-2026-1001")
	_, bidSafe := findAssessment("b-safe", "CVE-2026-1001")
	_, bidUnlisted := findAssessment("b-unlisted", "CVE-2026-1002")
	aidS1Review, bidS1Review := findAssessment("b-s1review", "CVE-2026-1001")

	// Dispatch jobs and post callbacks:
	// - b-used: agent returns 'used' with secretSnippet
	// - b-notused: agent returns 'not_used'
	for {
		ok, err := h.reach.DispatchOnce(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
	}

	postCallback := func(aid int64, payload []byte) {
		jobID := testapi.Value[int64](h.api, `SELECT max(j.id) FROM analysis_job j
 JOIN code_usage_assessment cu ON cu.id=j.code_usage_id
 WHERE cu.assessment_id=$1 AND j.status IN ('dispatched','running')`, aid)
		ts := fmt.Sprint(time.Now().Unix())
		mac := hmac.New(sha256.New, []byte(cbSecret))
		mac.Write([]byte(ts + "."))
		mac.Write(payload)
		h.api.Root.Do("POST", fmt.Sprintf("internal/analysis-jobs/%d/result", jobID),
			testapi.Upload{Type: "application/json", Body: payload}, 200,
			"X-Pointer-Timestamp", ts,
			"X-Pointer-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	usedPayload, _ := json.Marshal(map[string]any{
		"verdict":     "used",
		"confidence":  0.95,
		"searchScope": "src/**",
		"callSites": []map[string]any{{
			"file":    "src/Pay.java",
			"line":    42,
			"symbol":  "JSONParser.parse",
			"snippet": secretSnippet,
			"kind":    "direct_call",
		}},
	})
	postCallback(aidUsed, usedPayload)
	postCallback(aidNotUsed, []byte(`{"verdict":"not_used","confidence":0.9,"searchScope":"src/**"}`))
	postCallback(aidPossibly, []byte(`{"verdict":"possibly_used","confidence":0.6,"searchScope":"src/**"}`))

	// Add Stage-1 human false-positive review on b-s1review (CVE-2026-1001).
	h.security.Start(fmt.Sprintf("assessments/%d/reviews", aidS1Review), map[string]any{
		"conclusion": "not_affected",
		"rationale":  "該模組在建置期已移除",
	})
	h.work()

	// Helper to fetch OpenVEX & CycloneDX and index entries by (vulnKey, buildID) or ref.
	fetchOpenVEX := func() (map[string]any, string) {
		_, body := h.owner.DoRaw("GET", fmt.Sprintf("services/%d/vex?format=openvex", h.service), nil, 200)
		var doc map[string]any
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		return doc, string(body)
	}
	fetchCDX := func() (map[string]any, string) {
		_, body := h.owner.DoRaw("GET", fmt.Sprintf("services/%d/vex?format=cyclonedx", h.service), nil, 200)
		var doc map[string]any
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		return doc, string(body)
	}

	findOVStmt := func(doc map[string]any, vulnKey string, buildID int64) map[string]any {
		wantProduct := fmt.Sprintf("urn:pointer:service:%d:build:%d", h.service, buildID)
		for _, raw := range doc["statements"].([]any) {
			st := raw.(map[string]any)
			if st["vulnerability"].(map[string]any)["name"] == vulnKey {
				prods := st["products"].([]any)
				if prods[0].(map[string]any)["@id"] == wantProduct {
					return st
				}
			}
		}
		t.Fatalf("OpenVEX statement not found for (%s, build %d)", vulnKey, buildID)
		return nil
	}

	// Check BEFORE human review on b-notused:
	// - b-used: affected
	// - b-notused (unreviewed AI not_used!): MUST STILL BE affected (NEVER not_affected)
	// - b-nocoords (undetermined missing_coordinates): MUST BE affected
	// - b-safe (stage-1 deterministic not_affected): not_affected
	// - b-s1review (stage-1 human reviewed not_affected): not_affected with reviewer & rationale
	// - b-unlisted (unlisted_version): under_investigation
	ovDoc, ovRaw := fetchOpenVEX()
	cdxDoc, cdxRaw := fetchCDX()

	// Redaction check: zero secrets, snippets, repo_url, endpoints, or account emails.
	for _, forbidden := range []string{secretToken, secretSnippet, secretRepo, srv.URL, "secret-org", ownerEmail, secEmail} {
		if strings.Contains(ovRaw, forbidden) || strings.Contains(cdxRaw, forbidden) {
			t.Fatalf("VEX leaked forbidden string %q", forbidden)
		}
	}

	if got := findOVStmt(ovDoc, "CVE-2026-1001", bidUsed)["status"]; got != "affected" {
		t.Fatalf("b-used status=%v, want affected", got)
	}
	if got := findOVStmt(ovDoc, "CVE-2026-1001", bidNotUsed)["status"]; got != "affected" {
		t.Fatalf("unreviewed AI not_used status=%v, want affected", got)
	}
	if got := findOVStmt(ovDoc, "CVE-2026-1001", bidPossibly)["status"]; got != "affected" {
		t.Fatalf("possibly_used status=%v, want affected", got)
	}
	if got := findOVStmt(ovDoc, "CVE-2026-1001", bidNoCoords)["status"]; got != "affected" {
		t.Fatalf("missing_coordinates status=%v, want affected", got)
	}
	if st := findOVStmt(ovDoc, "CVE-2026-1001", bidSafe); st["status"] != "not_affected" || st["justification"] != "vulnerable_code_not_present" {
		t.Fatalf("b-safe stmt=%v", st)
	}
	if st := findOVStmt(ovDoc, "CVE-2026-1001", bidS1Review); st["status"] != "not_affected" ||
		!strings.Contains(fmt.Sprint(st["impact_statement"]), "security") ||
		!strings.Contains(fmt.Sprint(st["impact_statement"]), "該模組在建置期已移除") {
		t.Fatalf("b-s1review stmt=%v", st)
	}
	if st := findOVStmt(ovDoc, "CVE-2026-1002", bidUnlisted); st["status"] != "under_investigation" {
		t.Fatalf("b-unlisted stmt=%v", st)
	}
	if st := findOVStmt(ovDoc, "CVE-2026-1003", bidUsed); st["status"] != "under_investigation" {
		t.Fatalf("suspected status=%v, want under_investigation", st["status"])
	}

	// Verify CycloneDX states as well (multi-build must keep b-used, b-notused, b-possibly, b-nocoords without collapsing).
	countCDX := func(vulnKey, state string) int {
		n := 0
		for _, raw := range cdxDoc["vulnerabilities"].([]any) {
			v := raw.(map[string]any)
			if v["id"] == vulnKey && v["analysis"].(map[string]any)["state"] == state {
				n++
			}
		}
		return n
	}
	if got := countCDX("CVE-2026-1001", "exploitable"); got < 4 {
		t.Fatalf("expected >=4 exploitable entries for CVE-2026-1001, got %d", got)
	}
	if got := countCDX("CVE-2026-1002", "in_triage"); got == 0 {
		t.Fatalf("expected in_triage entry for unlisted_version CVE-2026-1002")
	}
	if got := countCDX("CVE-2026-1003", "in_triage"); got == 0 {
		t.Fatalf("expected in_triage entry for suspected CVE-2026-1003")
	}

	// Confirm b-notused with action='downgrade' -> MUST STILL BE affected / exploitable!
	h.owner.Do("POST", fmt.Sprintf("assessments/%d/code-usage/confirm", aidNotUsed), map[string]any{
		"conclusion": "not_used",
		"action":     "downgrade",
		"note":       "先降級觀察",
	}, 200)
	ovDoc, _ = fetchOpenVEX()
	if got := findOVStmt(ovDoc, "CVE-2026-1001", bidNotUsed)["status"]; got != "affected" {
		t.Fatalf("downgraded status=%v, want affected", got)
	}

	// Confirm b-notused with action='exclude' -> becomes not_affected (code_not_reachable) with reviewer & note!
	h.owner.Do("POST", fmt.Sprintf("assessments/%d/code-usage/confirm", aidNotUsed), map[string]any{
		"conclusion": "not_used",
		"action":     "exclude",
		"note":       "人工複核確認未呼叫 parsePayload",
	}, 200)
	ovDoc, _ = fetchOpenVEX()
	stExcl := findOVStmt(ovDoc, "CVE-2026-1001", bidNotUsed)
	if stExcl["status"] != "not_affected" || stExcl["justification"] != "vulnerable_code_not_present" {
		t.Fatalf("excluded stmt=%v", stExcl)
	}
	imp := fmt.Sprint(stExcl["impact_statement"])
	if !strings.Contains(imp, "owner") || !strings.Contains(imp, "人工複核確認未呼叫 parsePayload") {
		t.Fatalf("impact_statement missing attribution/note: %q", imp)
	}
	// b-used must STILL be affected even though b-notused was excluded!
	if got := findOVStmt(ovDoc, "CVE-2026-1001", bidUsed)["status"]; got != "affected" {
		t.Fatalf("b-used affected status hidden by b-notused exclusion: %v", got)
	}

	// Precedence #2 even when cu.verdict was originally 'used': confirm b-used as not_used + exclude -> not_affected!
	h.owner.Do("POST", fmt.Sprintf("assessments/%d/code-usage/confirm", aidUsed), map[string]any{
		"conclusion": "not_used",
		"action":     "exclude",
		"note":       "實際為死碼路徑",
	}, 200)
	ovDoc, _ = fetchOpenVEX()
	if got := findOVStmt(ovDoc, "CVE-2026-1001", bidUsed)["status"]; got != "not_affected" {
		t.Fatalf("confirm not_used on cu.verdict='used' status=%v, want not_affected", got)
	}

	// Precedence #1: human override back to 'used' -> reverts VEX from not_affected back to affected / exploitable!
	h.owner.Do("POST", fmt.Sprintf("assessments/%d/code-usage/confirm", aidUsed), map[string]any{
		"conclusion": "used",
		"note":       "發現動態反射呼叫",
	}, 200)
	ovDoc, _ = fetchOpenVEX()
	if got := findOVStmt(ovDoc, "CVE-2026-1001", bidUsed)["status"]; got != "affected" {
		t.Fatalf("override back to used status=%v, want affected", got)
	}
	cdxDoc, _ = fetchCDX()
	foundOverrideExploitable := false
	for _, raw := range cdxDoc["vulnerabilities"].([]any) {
		v := raw.(map[string]any)
		if v["id"] == "CVE-2026-1001" && v["analysis"].(map[string]any)["state"] == "exploitable" &&
			strings.Contains(fmt.Sprint(v["analysis"].(map[string]any)["detail"]), "發現動態反射呼叫") {
			foundOverrideExploitable = true
		}
	}
	if !foundOverrideExploitable {
		t.Fatalf("expected CycloneDX exploitable entry reflecting human override to used")
	}

	assertCDXBuildState := func(doc map[string]any, vulnKey, buildName, wantState string) {
		t.Helper()
		for _, raw := range doc["vulnerabilities"].([]any) {
			v := raw.(map[string]any)
			an := v["analysis"].(map[string]any)
			if v["id"] == vulnKey && strings.HasPrefix(fmt.Sprint(an["detail"]), "Build "+buildName+" ") {
				if an["state"] != wantState {
					t.Fatalf("CDX (%s, %s) state=%v, want %s", vulnKey, buildName, an["state"], wantState)
				}
				return
			}
		}
		t.Fatalf("CDX entry not found for (%s, %s)", vulnKey, buildName)
	}

	// Pending and agent_timeout (undetermined) must NEVER emit not_affected in OpenVEX or CycloneDX.
	testdb.Exec(h.T, h.api.DB, "UPDATE code_usage_assessment SET verdict='pending', review_conclusion=NULL, review_action=NULL, reviewed_by=NULL, reviewed_at=NULL, review_note=NULL WHERE assessment_id=$1", aidNotUsed)
	ovDoc, _ = fetchOpenVEX()
	if got := findOVStmt(ovDoc, "CVE-2026-1001", bidNotUsed)["status"]; got != "affected" {
		t.Fatalf("pending status=%v, want affected", got)
	}
	cdxDoc, _ = fetchCDX()
	assertCDXBuildState(cdxDoc, "CVE-2026-1001", "b-notused", "exploitable")
	testdb.Exec(h.T, h.api.DB, "UPDATE code_usage_assessment SET verdict='undetermined', failure_reason='agent_timeout' WHERE assessment_id=$1", aidNotUsed)
	ovDoc, _ = fetchOpenVEX()
	if got := findOVStmt(ovDoc, "CVE-2026-1001", bidNotUsed)["status"]; got != "affected" {
		t.Fatalf("agent_timeout status=%v, want affected", got)
	}
	cdxDoc, _ = fetchCDX()
	assertCDXBuildState(cdxDoc, "CVE-2026-1001", "b-notused", "exploitable")

	// Also verify buildId scoping returns only that build.
	_, singleBody := h.owner.DoRaw("GET", fmt.Sprintf("services/%d/vex?format=openvex&buildId=%d", h.service, bidSafe), nil, 200)
	var singleDoc map[string]any
	if err := json.Unmarshal(singleBody, &singleDoc); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fmt.Sprint(singleDoc["@id"]), fmt.Sprintf("buildId=%d", bidSafe)) {
		t.Fatalf("@id missing buildId: %v", singleDoc["@id"])
	}
	for _, raw := range singleDoc["statements"].([]any) {
		prodID := raw.(map[string]any)["products"].([]any)[0].(map[string]any)["@id"]
		if prodID != fmt.Sprintf("urn:pointer:service:%d:build:%d", h.service, bidSafe) {
			t.Fatalf("unexpected build in buildId-scoped VEX: %v", prodID)
		}
	}
	_ = aidNoCoords
}

func TestVEXSchemaEdgeCasesAndBuildScoping(t *testing.T) {
	h := startHarness(t)

	// Rename service to CJK + spaces so PURL safety is verified.
	projID := testapi.Value[int64](h.api, "SELECT project_id FROM service WHERE id=$1", h.service)
	cjkSvc := h.owner.Create("services", map[string]any{"name": "金流 帳務服務", "projectId": projID})

	// Build 1: retired historical non-deployed build (should be excluded when buildId omitted).
	h.buildCustom(cjkSvc, h.owner, "b-retired", "1.0", standardLedgerBOM("1.0"), "historical", "true")
	retiredID := testapi.Value[int64](h.api, "SELECT id FROM build WHERE service_id=$1 AND name='b-retired'", cjkSvc)
	testdb.Exec(h.T, h.api.DB, "UPDATE build SET retired_at=now(), retired_by=1, retirement_evidence='已下架' WHERE id=$1", retiredID)

	// Build 2: older non-retired build, deployed to production -> included!
	// Uses a component with empty version and no PURL to test both edge cases.
	noPurlNoVerBOM := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
 "metadata":{"component":{"bom-ref":"app","type":"application","name":"cjk-app","version":""}},
 "components":[{"bom-ref":"lib1","type":"library","name":"custom-lib"}],
 "dependencies":[{"ref":"app","dependsOn":["lib1"]},{"ref":"lib1"}]}`
	h.buildCustom(cjkSvc, h.owner, "b-deployed", "1.0", noPurlNoVerBOM)
	deployedID := testapi.Value[int64](h.api, "SELECT id FROM build WHERE service_id=$1 AND name='b-deployed'", cjkSvc)
	testdb.Exec(h.T, h.api.DB, "UPDATE build SET version='' WHERE id=$1", deployedID)
	h.owner.Do("POST", fmt.Sprintf("services/%d/deployments/manual", cjkSvc), map[string]any{
		"environment": "production",
		"complete":    true,
		"observedAt":  time.Now().Add(-time.Hour),
		"evidence":    "deploy",
		"members":     []any{map[string]any{"buildId": "b-deployed", "count": 1}},
	}, 200, "Idempotency-Key", rand.Text())

	// Build 3: newest active build with space in version, NOT deployed -> included as latest active build!
	h.buildCustom(cjkSvc, h.owner, "b-latest", "2.0 beta", standardLedgerBOM("1.4"))
	latestID := testapi.Value[int64](h.api, "SELECT id FROM build WHERE service_id=$1 AND name='b-latest'", cjkSvc)

	// Publish:
	// 1) Unscored KEV (no score_revision) matching custom-lib via manual undetermined/confirmed assessment,
	//    or publish a CVE with score on CVSS 2.0 / 3.0 / 3.1 / 4.0 to test CVSS method mapping.
	// Let's publish 4 CVEs with different CVSS versions + 1 unscored KEV.
	score65 := 6.5
	score70 := 7.0
	score88 := 8.8
	score99 := 9.9
	h.publishAdvisory("CVE-2026-2001", &score65, "2.0", false, "unaffected", "1.5")
	h.publishAdvisory("CVE-2026-2002", &score70, "3.0", false, "unaffected", "1.5")
	h.publishAdvisory("CVE-2026-2003", &score88, "3.1", false, "unaffected", "1.5")
	h.publishAdvisory("CVE-2026-2004", &score99, "4.0", false, "unaffected", "1.5")
	kevVulnID := h.publishAdvisory("CVE-2026-2005", nil, "3.1", true, "unaffected", "1.5")

	// Also attach an assessment for custom-lib (empty version, no PURL) on b-deployed to CVE-2026-2005 (unscored KEV).
	testdb.Exec(h.T, h.api.DB, `INSERT INTO assessment(revision_id,component_id,category,vulnerability_id,verdict,reason,urgency,score,kev,evidence,digest,basis,rule_version)
 SELECT b.revision_id, c.id, c.category, $2, 'confirmed', 'reviewed', 'immediate', NULL, true, '[]'::jsonb, '\x01'::bytea, '\x01'::bytea, 1
 FROM build b JOIN component_occurrence c ON c.revision_id=b.revision_id
 WHERE b.id=$1 AND c.name='custom-lib'`, deployedID, kevVulnID)

	// Export OpenVEX (omitted buildId): should include b-deployed and b-latest, and EXCLUDE b-retired.
	_, ovBytes := h.owner.DoRaw("GET", fmt.Sprintf("services/%d/vex?format=openvex", cjkSvc), nil, 200)
	var ovDoc map[string]any
	if err := json.Unmarshal(ovBytes, &ovDoc); err != nil {
		t.Fatal(err)
	}
	seenDeployed, seenLatest, seenRetired := false, false, false
	for _, raw := range ovDoc["statements"].([]any) {
		st := raw.(map[string]any)
		prod := st["products"].([]any)[0].(map[string]any)
		pid := fmt.Sprint(prod["@id"])
		purl := fmt.Sprint(prod["identifiers"].(map[string]any)["purl"])
		switch pid {
		case fmt.Sprintf("urn:pointer:service:%d:build:%d", cjkSvc, retiredID):
			seenRetired = true
		case fmt.Sprintf("urn:pointer:service:%d:build:%d", cjkSvc, deployedID):
			seenDeployed = true
			// Empty build.Version -> omit @version.
			wantPURL := fmt.Sprintf("pkg:generic/service-%d", cjkSvc)
			if purl != wantPURL {
				t.Fatalf("empty build version purl=%q, want %q", purl, wantPURL)
			}
			// No PURL component -> subcomponent @id falls back to urn:pointer:component:<escaped identity>, identifiers omitted.
			sub := prod["subcomponents"].([]any)[0].(map[string]any)
			if !strings.HasPrefix(fmt.Sprint(sub["@id"]), "urn:pointer:component:") {
				t.Fatalf("expected urn:pointer:component: fallback, got %v", sub["@id"])
			}
			if _, hasIdent := sub["identifiers"]; hasIdent {
				t.Fatalf("expected identifiers omitted when c.PURL is empty, got %v", sub["identifiers"])
			}
		case fmt.Sprintf("urn:pointer:service:%d:build:%d", cjkSvc, latestID):
			seenLatest = true
			wantPURL := fmt.Sprintf("pkg:generic/service-%d@%s", cjkSvc, url.PathEscape("2.0 beta"))
			if purl != wantPURL {
				t.Fatalf("escaped build version purl=%q, want %q", purl, wantPURL)
			}
		}
	}
	if !seenDeployed || !seenLatest || seenRetired {
		t.Fatalf("build scoping mismatch: deployed=%v latest=%v retired=%v", seenDeployed, seenLatest, seenRetired)
	}

	// Explicit ?buildId=<retiredID> includes b-retired!
	_, retBytes := h.owner.DoRaw("GET", fmt.Sprintf("services/%d/vex?format=openvex&buildId=%d", cjkSvc, retiredID), nil, 200)
	var retDoc map[string]any
	if err := json.Unmarshal(retBytes, &retDoc); err != nil {
		t.Fatal(err)
	}
	if len(retDoc["statements"].([]any)) == 0 {
		t.Fatalf("expected statements for explicit retired buildId")
	}

	// Export CycloneDX and check ratings, CVSS method mapping, omitted ratings on unscored KEV, and omitted versions on empty c.Version.
	_, cdxBytes := h.owner.DoRaw("GET", fmt.Sprintf("services/%d/vex?format=cyclonedx", cjkSvc), nil, 200)
	var cdxDoc map[string]any
	if err := json.Unmarshal(cdxBytes, &cdxDoc); err != nil {
		t.Fatal(err)
	}
	methods := map[string]string{}
	for _, raw := range cdxDoc["vulnerabilities"].([]any) {
		v := raw.(map[string]any)
		id := fmt.Sprint(v["id"])
		if id == "CVE-2026-2005" {
			// Check unscored KEV on b-deployed (custom-lib without version): no ratings, no affects[].versions!
			aff := v["affects"].([]any)[0].(map[string]any)
			if fmt.Sprint(aff["ref"]) == fmt.Sprintf("urn:pointer:service:%d:build:%d:component:%d",
				cjkSvc, deployedID, testapi.Value[int64](h.api, "SELECT id FROM component_occurrence WHERE revision_id=(SELECT revision_id FROM build WHERE id=$1) AND name='custom-lib'", deployedID)) {
				if _, hasRatings := v["ratings"]; hasRatings {
					t.Fatalf("expected ratings omitted for unscored KEV, got %v", v["ratings"])
				}
				if _, hasVersions := aff["versions"]; hasVersions {
					t.Fatalf("expected affects[].versions omitted when c.Version=='', got %v", aff["versions"])
				}
			}
			continue
		}
		ratings, ok := v["ratings"].([]any)
		if !ok || len(ratings) != 1 {
			t.Fatalf("expected 1 rating for %s, got %v", id, v["ratings"])
		}
		methods[id] = fmt.Sprint(ratings[0].(map[string]any)["method"])
	}
	wantMethods := map[string]string{
		"CVE-2026-2001": "CVSSv2",
		"CVE-2026-2002": "CVSSv3",
		"CVE-2026-2003": "CVSSv31",
		"CVE-2026-2004": "CVSSv4",
	}
	for k, want := range wantMethods {
		if methods[k] != want {
			t.Fatalf("%s method=%q, want %q", k, methods[k], want)
		}
	}
}
