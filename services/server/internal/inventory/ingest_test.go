package inventory_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"

	"pointer/server/internal/identity"
	"pointer/server/internal/inventory"
	"pointer/server/internal/matching"
	"pointer/server/internal/platform"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

func sampleSBOM(spec, ledger string, extraMeta string) string {
	meta := `"component":{"bom-ref":"app","type":"application","name":"payment","version":"1.0"}`
	if extraMeta != "" {
		meta = extraMeta
	}
	return fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":%q,"serialNumber":"urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79","version":1,
 "metadata":{%s},
 "components":[
  {"bom-ref":"web","type":"framework","group":"org.example","name":"web","version":"3.1","purl":"pkg:maven/org.example/web@3.1"},
  {"bom-ref":"ledger","type":"library","group":"org.example","name":"ledger","version":%q,"purl":"pkg:maven/org.example/ledger@%s"}],
 "dependencies":[{"ref":"app","dependsOn":["web"]},{"ref":"web","dependsOn":["ledger"]},{"ref":"ledger","dependsOn":[]}]}`,
		spec, meta, ledger, ledger)
}

func multipartIngest(file string, fields ...string) testapi.Upload {
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for i := 0; i+1 < len(fields); i += 2 {
		form.WriteField(fields[i], fields[i+1])
	}
	part, _ := form.CreateFormFile("file", "bom.json")
	part.Write([]byte(file))
	form.Close()
	return testapi.Upload{Type: form.FormDataContentType(), Body: body.Bytes()}
}

func TestIngestV201AndCoordinates(t *testing.T) {
	db := testdb.New(t)
	api := testapi.New(t, db, func(m *http.ServeMux, auth *identity.Server) {
		inventory.Register(m, auth, 64<<10)
	})
	pay := api.Root.Create("teams", map[string]any{"name": "付款組"})
	ship := api.Root.Create("teams", map[string]any{"name": "物流組"})
	owner := api.Member("owner", pay, "team_owner")
	reader := api.Member("reader", pay, "viewer")
	other := api.Member("other", ship, "team_owner")
	project := owner.Create("projects", map[string]any{"name": "商城", "teamId": pay})
	svc := owner.Create("services", map[string]any{"name": "付款", "projectId": project})
	otherSvc := other.Create("services", map[string]any{"name": "物流", "projectId": other.Create("projects", map[string]any{"name": "配送", "teamId": ship})})

	api.Publish(testapi.Document{Source: "osv", ID: "CVE-2026-100", Title: "CVE-2026-100", Score: 9.8, Package: "maven/org.example/ledger", Below: "2.0"})

	tokResp := owner.Do("POST", fmt.Sprintf("services/%d/ingest-tokens", svc), map[string]any{"name": "husky-runner"}, 200)
	tokenID := int64(tokResp["id"].(float64))
	bearer := "Bearer " + tokResp["token"].(string)
	ingestPath := fmt.Sprintf("services/%d/sboms/ingest", svc)

	work := func() {
		platform.Drain(t.Context(), db, platform.Lane{"sbom.import": inventory.Import, "match": matching.Match})
	}
	expect := func(value any, path, want string) {
		t.Helper()
		if got := testapi.Get(value, path); got != want {
			t.Errorf("%s is %s, want %s", path, got, want)
		}
	}

	// 1. Auth happens BEFORE payload validation: invalid JSON with missing/cross-service token returns 401/403, not 422.
	api.Root.Do("POST", ingestPath, testapi.Upload{Type: "application/json", Body: []byte("{bad")}, 401)
	api.Root.Do("POST", fmt.Sprintf("services/%d/sboms/ingest", otherSvc), testapi.Upload{Type: "application/json", Body: []byte("{bad")}, 403, "Authorization", bearer)
	if denied := testapi.Value[int](api, "SELECT count(*) FROM audit_event WHERE action='sbom.ingest.access'"); denied != 2 {
		t.Fatalf("expected 2 ingest denial audit rows, got %d", denied)
	}

	// 2. Envelope JSON (application/json; charset=utf-8) with CycloneDX 1.6, Husky User-Agent, and SHA-1 commit.
	sha1 := "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
	envBody, _ := json.Marshal(map[string]any{
		"buildId":   "build-16",
		"version":   "1.6.0",
		"repoUrl":   "https://github.com/acme/payment.git",
		"commitSha": strings.ToUpper(sha1),
		"branch":    "main",
		"sbom":      json.RawMessage(sampleSBOM("1.6", "1.4", "")),
	})
	accepted := api.Root.Do("POST", ingestPath, testapi.Upload{Type: "application/json; charset=utf-8", Body: envBody}, 202,
		"Authorization", bearer, "User-Agent", "husky-cli/2.0", "Idempotency-Key", "ingest-key-0001")
	sbom1 := testapi.Get(accepted, "sbomId")
	expect(accepted, "buildName", "build-16")

	ci := api.Visitor()
	jobPath := ingestPath + "/jobs/" + testapi.Get(accepted, "jobId")
	poll := func(auth string, code int) map[string]any {
		t.Helper()
		return ci.Do("GET", jobPath, nil, code, "Authorization", auth)
	}
	poll("", 401)
	pending := poll(bearer, 200)
	if len(pending) != 2 || pending["jobId"] != accepted["jobId"] || pending["status"] != "accepted" {
		t.Fatalf("unexpected job response: %v", pending)
	}
	ci.Do("GET", "jobs/"+testapi.Get(accepted, "jobId"), nil, 401, "Authorization", bearer)
	second := owner.Do("POST", fmt.Sprintf("services/%d/ingest-tokens", svc), map[string]any{"name": "second"}, 200)
	poll("Bearer "+second["token"].(string), 404)
	ci.Do("GET", fmt.Sprintf("services/%d/sboms/ingest/jobs/%s", otherSvc, testapi.Get(accepted, "jobId")), nil, 404, "Authorization", bearer)
	foreign := other.Do("POST", fmt.Sprintf("services/%d/ingest-tokens", otherSvc), map[string]any{"name": "foreign"}, 200)
	ci.Do("GET", fmt.Sprintf("services/%d/sboms/ingest/jobs/%s", otherSvc, testapi.Get(accepted, "jobId")), nil, 404, "Authorization", "Bearer "+foreign["token"].(string))

	// Same Idempotency-Key with different coordinates -> 409 idempotency_conflict; same request replays 202.
	headers, replay := ci.DoRaw("POST", ingestPath, testapi.Upload{Type: "application/json", Body: envBody}, 202,
		"Authorization", bearer, "User-Agent", "husky-cli/2.0", "Idempotency-Key", "ingest-key-0001")
	var repeated map[string]any
	if err := json.Unmarshal(replay, &repeated); err != nil {
		t.Fatal(err)
	}
	expect(repeated, "sbomId", sbom1)
	expect(repeated, "jobId", testapi.Get(accepted, "jobId"))
	if headers.Get("Location") != "/api/v1/jobs/"+testapi.Get(accepted, "jobId") {
		t.Fatal("changed session job location")
	}
	diffCoordBody, _ := json.Marshal(map[string]any{
		"buildId":   "build-16",
		"version":   "1.6.0",
		"repoUrl":   "https://github.com/acme/other.git",
		"commitSha": sha1,
		"branch":    "main",
		"sbom":      json.RawMessage(sampleSBOM("1.6", "1.4", "")),
	})
	api.Root.Do("POST", ingestPath, testapi.Upload{Type: "application/json", Body: diffCoordBody}, 409,
		"Authorization", bearer, "User-Agent", "husky-cli/2.0", "Idempotency-Key", "ingest-key-0001")

	work()
	item := reader.Do("GET", "sboms/"+sbom1, nil, 200)
	expect(item, "state", "ready")
	expect(item, "jobStatus", "completed")
	expect(poll(bearer, 200), "status", "completed")
	expect(item, "createdBy", "<nil>")
	expect(item, "ingestTokenId", fmt.Sprint(tokenID))
	expect(item, "build.repoUrl", "https://github.com/acme/payment.git")
	expect(item, "build.commitSha", sha1)
	expect(item, "build.branch", "main")
	expect(item, "build.sourceProvider", "github")
	expect(item, "build.ingestSource", "husky")
	if matched := testapi.Value[int](api, "SELECT count(*) FROM assessment WHERE revision_id=$1::text::bigint AND verdict='confirmed'", sbom1); matched != 1 {
		t.Fatalf("expected 1 confirmed assessment after V2-01 ingest, got %d", matched)
	}

	// 3. Raw CycloneDX 1.7 JSON (application/vnd.cyclonedx+json) with metadata.properties + externalReferences fallback, no Idempotency-Key.
	sha256Commit := strings.Repeat("0123456789abcdef", 4)
	raw17 := sampleSBOM("1.7", "1.5", fmt.Sprintf(`"properties":[
		{"name":"pointer:buildId","value":"build-17"},
		{"name":"pointer:commitSha","value":%q},
		{"name":"cdx:git:branch","value":"release/v2"}
	],"component":{
		"bom-ref":"app","type":"application","name":"payment","version":"1.7.0",
		"externalReferences":[{"type":"vcs","url":"git@gitlab.internal:acme/payment.git"}]
	}`, sha256Commit))
	rawRes := api.Root.Do("POST", ingestPath, testapi.Upload{Type: "application/vnd.cyclonedx+json", Body: []byte(raw17)}, 202, "Authorization", bearer)
	sbom2 := testapi.Get(rawRes, "sbomId")
	work()
	item2 := reader.Do("GET", "sboms/"+sbom2, nil, 200)
	expect(item2, "specVersion", "1.7")
	expect(item2, "build.name", "build-17")
	expect(item2, "build.version", "1.7.0")
	expect(item2, "build.repoUrl", "git@gitlab.internal:acme/payment.git")
	expect(item2, "build.commitSha", sha256Commit)
	expect(item2, "build.branch", "release/v2")
	expect(item2, "build.sourceProvider", "gitlab")
	expect(item2, "build.ingestSource", "ci")

	// 4. Multipart ingest with buildVersion alias and explicit override of metadata.
	mp := multipartIngest(sampleSBOM("1.6", "1.4", ""), "buildId", "build-mp", "buildVersion", "2.0.0", "ingestSource", "husky")
	mpRes := api.Root.Do("POST", ingestPath, mp, 202, "Authorization", bearer)
	expect(reader.Do("GET", "sboms/"+testapi.Get(mpRes, "sbomId"), nil, 200), "build.ingestSource", "husky")
	// Unequal version and buildVersion -> 422.
	api.Root.Do("POST", ingestPath, multipartIngest(sampleSBOM("1.6", "1.4", ""), "buildId", "build-bad", "version", "1.0", "buildVersion", "2.0"), 422, "Authorization", bearer)

	// 5. Coordinate-less ingest works (V2-05 readiness).
	noCoordEnv, _ := json.Marshal(map[string]any{
		"buildId": "build-nocoord",
		"version": "1.0.0",
		"sbom":    json.RawMessage(sampleSBOM("1.6", "1.4", "")),
	})
	noCoordRes := api.Root.Do("POST", ingestPath, testapi.Upload{Type: "application/json", Body: noCoordEnv}, 202, "Authorization", bearer)
	noCoordItem := reader.Do("GET", "sboms/"+testapi.Get(noCoordRes, "sbomId"), nil, 200)
	expect(noCoordItem, "build.repoUrl", "<nil>")
	expect(noCoordItem, "build.commitSha", "<nil>")
	expect(noCoordItem, "build.branch", "<nil>")
	expect(noCoordItem, "build.sourceProvider", "<nil>")

	// 6. Backfill NULL coordinates on existing build succeeds and increments rowVersion; conflicting non-null coordinates -> 409 build_mismatch.
	backfillEnv, _ := json.Marshal(map[string]any{
		"buildId": "build-nocoord",
		"version": "1.0.0",
		"repoUrl": "https://github.com/acme/backfill.git",
		"branch":  "main",
		"sbom":    json.RawMessage(sampleSBOM("1.6", "1.5", "")),
	})
	backfillRes := api.Root.Do("POST", ingestPath, testapi.Upload{Type: "application/json", Body: backfillEnv}, 202, "Authorization", bearer)
	backfillItem := reader.Do("GET", "sboms/"+testapi.Get(backfillRes, "sbomId"), nil, 200)
	expect(backfillItem, "build.rowVersion", "2")
	expect(backfillItem, "build.repoUrl", "https://github.com/acme/backfill.git")
	expect(backfillItem, "build.sourceProvider", "github")

	for _, conflict := range []map[string]any{
		{"buildId": "build-nocoord", "version": "1.0.1", "sbom": json.RawMessage(sampleSBOM("1.6", "1.5", ""))},
		{"buildId": "build-nocoord", "version": "1.0.0", "repoUrl": "https://github.com/acme/different.git", "sbom": json.RawMessage(sampleSBOM("1.6", "1.5", ""))},
		{"buildId": "build-nocoord", "version": "1.0.0", "branch": "develop", "sbom": json.RawMessage(sampleSBOM("1.6", "1.5", ""))},
		{"buildId": "build-16", "version": "1.6.0", "commitSha": strings.Repeat("f", 40), "sbom": json.RawMessage(sampleSBOM("1.6", "1.5", ""))},
	} {
		b, _ := json.Marshal(conflict)
		expect(api.Root.Do("POST", ingestPath, testapi.Upload{Type: "application/json", Body: b}, 409, "Authorization", bearer), "code", "build_mismatch")
	}

	// 7. Reject embedded credentials in repoUrl (422), missing/null/non-object sbom (422), unknown envelope fields (422).
	for _, bad := range []map[string]any{
		{"buildId": "b-cred", "version": "1.0", "repoUrl": "https://user:pass@github.com/acme/app.git", "sbom": json.RawMessage(sampleSBOM("1.6", "1.4", ""))},
		{"buildId": "b-cred2", "version": "1.0", "repoUrl": "ssh://git:secret@github.com/acme/app.git", "sbom": json.RawMessage(sampleSBOM("1.6", "1.4", ""))},
		{"buildId": "b-null", "version": "1.0", "sbom": nil},
		{"buildId": "b-arr", "version": "1.0", "sbom": []int{1, 2}},
		{"buildId": "b-extra", "version": "1.0", "extraField": true, "sbom": json.RawMessage(sampleSBOM("1.6", "1.4", ""))},
	} {
		b, _ := json.Marshal(bad)
		api.Root.Do("POST", ingestPath, testapi.Upload{Type: "application/json", Body: b}, 422, "Authorization", bearer)
	}

	// 8. SBOM_MAX_BYTES enforcement (limit = 64 KiB, outer JSON cap = 128 KiB).
	baseSBOM := sampleSBOM("1.6", "1.4", "")
	oversizedSBOM := baseSBOM[:len(baseSBOM)-1] + strings.Repeat(" ", 65<<10) + "}"
	api.Root.Do("POST", ingestPath, testapi.Upload{Type: "application/vnd.cyclonedx+json", Body: []byte(oversizedSBOM)}, 413, "Authorization", bearer)
	oversizedEnv := fmt.Sprintf(`{"buildId":"b-big","version":"1.0","sbom":%s}`, oversizedSBOM)
	api.Root.Do("POST", ingestPath, testapi.Upload{Type: "application/json", Body: []byte(oversizedEnv)}, 413, "Authorization", bearer)
	// Envelope padding up to 64 KiB with SBOM <= limit is accepted; outer > limit + 64 KiB is 413.
	paddedValid := fmt.Sprintf(`{"buildId":"b-pad","version":"1.0","sbom":%s}%s`, baseSBOM, strings.Repeat(" ", 32<<10))
	api.Root.Do("POST", ingestPath, testapi.Upload{Type: "application/json", Body: []byte(paddedValid)}, 202, "Authorization", bearer)
	tooBigOuter := fmt.Sprintf(`{"buildId":"b-huge","version":"1.0","sbom":%s}%s`, baseSBOM, strings.Repeat(" ", 129<<10))
	api.Root.Do("POST", ingestPath, testapi.Upload{Type: "application/json", Body: []byte(tooBigOuter)}, 413, "Authorization", bearer)

	// 9. Manual POST /services/{id}/sboms accepts optional coordinates and includes them in idempotency digest.
	manualPath := fmt.Sprintf("services/%d/sboms", svc)
	manualReq := multipartIngest(sampleSBOM("1.6", "1.4", ""), "buildId", "build-manual", "version", "1.0",
		"repoUrl", "https://github.com/acme/manual.git", "commitSha", sha1, "branch", "main")
	manualRes := owner.Do("POST", manualPath, manualReq, 202, "Idempotency-Key", "manual-coord-key")
	manualItem := reader.Do("GET", "sboms/"+testapi.Get(manualRes, "sbomId"), nil, 200)
	if testapi.Get(manualItem, "createdBy") == "<nil>" || testapi.Get(manualItem, "ingestTokenId") != "<nil>" {
		t.Fatalf("manual upload actor mismatch: createdBy=%s ingestTokenId=%s", testapi.Get(manualItem, "createdBy"), testapi.Get(manualItem, "ingestTokenId"))
	}
	expect(manualItem, "build.ingestSource", "manual")
	expect(manualItem, "build.repoUrl", "https://github.com/acme/manual.git")
	// Same Idempotency-Key with different repoUrl -> 409 idempotency_conflict.
	manualDiff := multipartIngest(sampleSBOM("1.6", "1.4", ""), "buildId", "build-manual", "version", "1.0",
		"repoUrl", "https://github.com/acme/manual2.git", "commitSha", sha1, "branch", "main")
	owner.Do("POST", manualPath, manualDiff, 409, "Idempotency-Key", "manual-coord-key")

	ci.Do("GET", ingestPath+"/jobs/"+testapi.Get(manualRes, "jobId"), nil, 404, "Authorization", bearer)
	mpJob := testapi.Get(mpRes, "jobId")
	mpPath := ingestPath + "/jobs/" + mpJob
	testdb.Exec(t, db, "UPDATE job SET state='running' WHERE id=$1::text::bigint", mpJob)
	expect(ci.Do("GET", mpPath, nil, 200, "Authorization", bearer), "status", "processing")
	testdb.Exec(t, db, "UPDATE job SET state='failed',error_code='sbom_reference' WHERE id=$1::text::bigint", mpJob)
	failed := ci.Do("GET", mpPath, nil, 200, "Authorization", bearer)
	expect(failed, "status", "failed")
	expect(failed, "errorCode", "sbom_reference")

	tokenPath := fmt.Sprintf("services/%d/ingest-tokens/%d", svc, tokenID)
	rotated := owner.Do("POST", tokenPath+"/rotate", map[string]int{"version": 1}, 200)
	poll(bearer, 401)
	newBearer := "Bearer " + rotated["token"].(string)
	expect(poll(newBearer, 200), "status", "completed")
	interrupted := testapi.Upload{Type: "application/json", Body: envBody, During: func() {
		if n := db.Stat().AcquiredConns(); n != 0 {
			t.Fatalf("ingest holds %d connections while reading", n)
		}
		owner.Do("DELETE", tokenPath, nil, 200)
	}}
	ci.Do("POST", ingestPath, interrupted, 401, "Authorization", newBearer, "User-Agent", "husky-cli/2.0", "Idempotency-Key", "ingest-key-0001")
	poll(newBearer, 401)
}
