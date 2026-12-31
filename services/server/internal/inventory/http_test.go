package inventory

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"

	"pointer/server/internal/identity"
	"pointer/server/internal/platform"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

func fileForm(file string, fields ...string) testapi.Upload {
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

func TestInventoryRoutes(t *testing.T) {
	db := testdb.New(t)
	api := testapi.New(t, db, func(m *http.ServeMux, auth *identity.Server) { Register(m, auth, 64<<10) })
	pay := api.Root.Create("teams", map[string]any{"name": "付款組"})
	ship := api.Root.Create("teams", map[string]any{"name": "物流組"})
	owner, reader, other := api.Member("owner", pay, "team_owner"), api.Member("reader", pay, "viewer"), api.Member("other", ship, "team_owner")
	project := owner.Create("projects", map[string]any{"name": "商城", "teamId": pay})
	service := owner.Create("services", map[string]any{"name": "付款", "projectId": project})
	path := fmt.Sprintf("services/%d/sboms", service)
	expect := func(value any, path, want string) {
		t.Helper()
		if got := testapi.Get(value, path); got != want {
			t.Errorf("%s is %s, want %s", path, got, want)
		}
	}
	work := func() { platform.Drain(t.Context(), db, platform.Lane{"sbom.import": Import}) }

	first := fileForm(sample("1.6", "1.4"), "buildId", "b14", "version", "1.4", "historical", "true")
	denied := first
	denied.During = func() { t.Fatal("read body before service authorization") }
	reader.Do("POST", path, denied, 403, "Idempotency-Key", "reader-attempt")
	other.Do("POST", path, first, 404, "Idempotency-Key", "other-attempt")
	owner.Do("POST", path, first, 422)
	accepted := owner.Do("POST", path, first, 202, "Idempotency-Key", "first-import")
	sbom, job := testapi.Get(accepted, "sbomId"), testapi.Get(accepted, "jobId")
	expect(reader.Do("GET", "sboms/"+sbom, nil, 200), "state", "pending")
	work()
	expect(reader.Do("GET", "jobs/"+job, nil, 200), "result.components", "6")
	other.Do("GET", "jobs/"+job, nil, 404)
	api.Root.Do("GET", "jobs/"+job, nil, 404)
	item := reader.Do("GET", "sboms/"+sbom, nil, 200)
	expect(item, "state", "ready")
	expect(item, "effective", "true")
	expect(item, "unlistedUnknown", "0")
	expect(item, "build.historical", "true")

	// The same request and the same content both lead to the same revision.
	expect(owner.Do("POST", path, first, 202, "Idempotency-Key", "first-import"), "sbomId", sbom)
	expect(owner.Do("POST", path, first, 202, "Idempotency-Key", "second-import"), "sbomId", sbom)
	changed := fileForm(sample("1.6", "1.5"), "buildId", "b14", "version", "1.4", "historical", "true")
	owner.Do("POST", path, changed, 409, "Idempotency-Key", "first-import")
	owner.Do("POST", path, fileForm(sample("1.6", "1.4"), "buildId", "b14", "version", "2.0"), 409, "Idempotency-Key", rand.Text())

	// Rejected files leave the effective inventory in place.
	for body, status := range map[string]int{"{": 422, strings.Replace(sample("1.6", "1.4"), "1.6", "1.4", 1): 422, strings.Repeat(" ", 65<<10): 413} {
		owner.Do("POST", path, fileForm(body, "buildId", "b14", "version", "1.4"), status, "Idempotency-Key", rand.Text())
	}
	owner.Do("POST", path, fileForm("{}", "buildId", "b14", "version", "1.4", "team", "1"), 422, "Idempotency-Key", rand.Text())
	expect(reader.Do("GET", path, nil, 200), "total", "1")

	// A second revision takes over. A late older one does not.
	next := testapi.Get(owner.Do("POST", path, changed, 202, "Idempotency-Key", rand.Text()), "sbomId")
	last := testapi.Get(owner.Do("POST", path, fileForm(sample("1.7", "1.6"), "buildId", "b14", "version", "1.4", "historical", "true"), 202, "Idempotency-Key", rand.Text()), "sbomId")
	testdb.Exec(t, db, "UPDATE job SET run_at=now()+interval '1 hour' WHERE id=(SELECT job_id FROM sbom_revision WHERE id=$1::text::bigint)", next)
	work()
	testdb.Exec(t, db, "UPDATE job SET run_at=now() WHERE kind='sbom.import'")
	work()
	list := reader.Do("GET", path, nil, 200)
	expect(list, "total", "3")
	expect(list, "items.0.id", last)
	expect(list, "items.0.effective", "true")
	expect(list, "items.1.effective", "false")
	expect(list, "items.1.state", "ready")

	// A failed import is visible and does not replace the effective revision.
	broken := testapi.Get(owner.Do("POST", path, fileForm(sample("1.7", "1.7"), "buildId", "b14", "version", "1.4", "historical", "true"), 202, "Idempotency-Key", rand.Text()), "sbomId")
	testdb.Exec(t, db, "UPDATE sbom_revision SET raw='{' WHERE id=$1::text::bigint", broken)
	work()
	item = reader.Do("GET", "sboms/"+broken, nil, 200)
	expect(item, "state", "failed")
	expect(item, "errorCode", "sbom_format")
	expect(reader.Do("GET", "sboms/"+last, nil, 200), "effective", "true")

	found := reader.Do("GET", "sboms/"+sbom+"/components?q=LEDGER", nil, 200)
	expect(found, "total", "1")
	expect(reader.Do("GET", "sboms/"+sbom+"/components?category=os", nil, 200), "items.0.identity", "deb/debian/openssl")
	detail := reader.Do("GET", "sboms/"+sbom+"/components/"+testapi.Get(found, "items.0.id"), nil, 200)
	expect(detail, "paths.0.0.name", "payment")
	expect(detail, "paths.0.1.name", "org.example/web")
	expect(detail, "parents", "1")
	reader.Do("GET", "sboms/"+last+"/components/"+testapi.Get(found, "items.0.id"), nil, 404)
	for _, hidden := range []string{path, "sboms/" + sbom, "sboms/" + sbom + "/components", "sboms/" + sbom + "/components/1"} {
		other.Do("GET", hidden, nil, 404)
		api.Root.Do("GET", hidden, nil, 404)
	}

	// Retirement needs evidence and the right to report deployments.
	build := "builds/" + testapi.Get(item, "build.id") + "/retirement"
	body := map[string]any{"version": 1, "retired": true, "evidence": "2026-12-01 機房下架單"}
	other.Do("PUT", build, body, 404)
	reader.Do("PUT", build, body, 403)
	owner.Do("PUT", build, map[string]any{"version": 1, "retired": true}, 422)
	owner.Do("PUT", build, body, 200)
	owner.Do("PUT", build, body, 409)
	expect(reader.Do("GET", "sboms/"+last, nil, 200), "build.retirementEvidence", "2026-12-01 機房下架單")
	owner.Do("PUT", build, map[string]any{"version": 2, "retired": false}, 200)

	// Only a build that may still run has a current inventory, however late
	// the history of another one is added.
	current := path + "?current=true"
	expect(reader.Do("GET", current, nil, 200), "total", "0")
	live := testapi.Get(owner.Do("POST", path, fileForm(sample("1.6", "1.8"), "buildId", "b18", "version", "1.8"), 202, "Idempotency-Key", rand.Text()), "sbomId")
	owner.Do("POST", path, fileForm(sample("1.6", "1.3"), "buildId", "b13", "version", "1.3", "historical", "true"), 202, "Idempotency-Key", rand.Text())
	work()
	expect(reader.Do("GET", current, nil, 200), "items.0.id", live)
	build = "builds/" + testapi.Get(reader.Do("GET", "sboms/"+live, nil, 200), "build.id") + "/retirement"
	owner.Do("PUT", build, body, 200)
	expect(reader.Do("GET", current, nil, 200), "total", "0")

	// Even a replay needs current service permission after the body arrives.
	first.During = func() {
		if n := db.Stat().AcquiredConns(); n != 0 {
			t.Fatalf("upload holds %d connections while reading", n)
		}
		testdb.Exec(t, db, "UPDATE membership SET role='viewer' WHERE account_id=(SELECT id FROM account WHERE name='owner')")
	}
	owner.Do("POST", path, first, 403, "Idempotency-Key", "first-import")
	testdb.Exec(t, db, "UPDATE membership SET role='team_owner' WHERE account_id=(SELECT id FROM account WHERE name='owner')")
	first.During = func() { testdb.Exec(t, db, "UPDATE account SET enabled=false WHERE name='owner'") }
	owner.Do("POST", path, first, 401, "Idempotency-Key", "disabled-owner")
	if testdb.Value[int](t, db, "SELECT count(*) FROM idempotency WHERE key='disabled-owner'") != 0 {
		t.Fatal("disabled owner reserved an idempotency key")
	}
}

func TestRepoURLAndCoordinateValidation(t *testing.T) {
	valid := []struct {
		url, host, provider string
	}{
		{"https://github.com/org/repo.git", "github.com", "github"},
		{"http://gitea.internal:3000/org/repo", "gitea.internal", "gitea"},
		{"https://gitlab.corp.local/group/sub/repo.git", "gitlab.corp.local", "gitlab"},
		{"https://bitbucket.org/org/repo", "bitbucket.org", "bitbucket"},
		{"https://dev.azure.com/org/proj/_git/repo", "dev.azure.com", "azure_devops"},
		{"https://myorg.visualstudio.com/proj/_git/repo", "myorg.visualstudio.com", "azure_devops"},
		{"ssh://git@github.com/org/repo.git", "github.com", "github"},
		{"ssh://git@git.internal.local:2222/team/app.git", "git.internal.local", ""},
		{"git@github.com:org/repo.git", "github.com", "github"},
		{"git@git.company.internal:team/app.git", "git.company.internal", ""},
	}
	for _, tc := range valid {
		host, ok := parseRepoURL(tc.url)
		if !ok || host != tc.host {
			t.Errorf("parseRepoURL(%q) = (%q, %v), want (%q, true)", tc.url, host, ok, tc.host)
		}
		if got := inferSourceProvider(host); got != tc.provider {
			t.Errorf("inferSourceProvider(%q) = %q, want %q", host, got, tc.provider)
		}
	}

	invalid := []string{
		"https://token@github.com/org/repo.git",
		"https://user:pass@github.com/org/repo.git",
		"https://@github.com/org/repo.git",
		"http://user@gitlab.com/org/repo",
		"ssh://git:secret@github.com/org/repo.git",
		"ssh://git:@github.com/org/repo.git",
		"ssh://@github.com/org/repo.git",
		"ssh://:secret@github.com/org/repo.git",
		"git:secret@github.com:org/repo.git",
		"@github.com:org/repo.git",
		"git@github.com:",
		"git@github.com:/",
		"https://github.com",
		"https://github.com/",
		"https://github.com/org/repo?token=1",
		"https://github.com/org/repo#frag",
		"git://github.com/org/repo.git",
		"file:///tmp/repo",
		"javascript:alert(1)",
		"https://github.com/org/repo with space",
		"https://github.com/org/repo\n",
		"https://github.com/org/" + strings.Repeat("a", 490),
	}
	for _, raw := range invalid {
		if host, ok := parseRepoURL(raw); ok {
			t.Errorf("parseRepoURL(%q) unexpectedly accepted with host %q", raw, host)
		}
	}

	// normalizeForm checks ingestSource User-Agent fallback, commit normalization, and branch limits.
	f := &form{build: "b1", version: "1.0", commitSHA: "  " + strings.Repeat("ABCDEF01", 5) + "  ", repoURL: "git@github.com:org/repo.git", branch: " main "}
	if err := normalizeForm(f, "husky-cli/1.0", true); err != nil {
		t.Fatal(err)
	}
	if f.commitSHA != strings.Repeat("abcdef01", 5) || f.branch != "main" || f.sourceProvider != "github" || f.ingestSource != "husky" {
		t.Fatalf("unexpected normalized form: %+v", f)
	}

	f2 := &form{build: "b2", version: "1.0"}
	if err := normalizeForm(f2, "curl/8.0", true); err != nil {
		t.Fatal(err)
	}
	if f2.ingestSource != "ci" {
		t.Fatalf("ingestSource=%q, want ci", f2.ingestSource)
	}
	f3 := &form{build: "b3", version: "1.0", ingestSource: "manual"}
	if err := normalizeForm(f3, "", true); err == nil {
		t.Fatal("expected manual ingestSource to be rejected on ingest")
	}
	f4 := &form{build: "b4", version: "1.0", commitSHA: "not-hex"}
	if err := normalizeForm(f4, "", true); err == nil {
		t.Fatal("expected invalid commitSha to be rejected")
	}
	f5 := &form{build: "b5", version: "1.0", branch: strings.Repeat("x", 256)}
	if err := normalizeForm(f5, "", true); err == nil {
		t.Fatal("expected overlong branch to be rejected")
	}
}

func TestArtifactReplayKey(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	f := form{build: "b", version: "1", digest: digest}
	if err := normalizeForm(&f, "", true); err != nil || f.artifactKey() != digest || f.artifactType != "image" {
		t.Fatal("legacy image key changed")
	}
	f.artifactDigest = "sha256:" + strings.Repeat("b", 64)
	if err := normalizeForm(&f, "", true); err == nil {
		t.Fatal("conflicting image digests accepted")
	}
	f = form{build: "b", version: "1", artifactType: "jar", artifactDigest: digest}
	if err := normalizeForm(&f, "", true); err != nil || f.artifactKey() == digest || f.digest != "" {
		t.Fatal("JAR treated as image")
	}
}

func huskyUpload(data string) testapi.Upload {
	return fileForm(data, "buildId", "orders-42", "version", "1.0", "ingestSource", "husky")
}

func prepareHuskyUpload(upload testapi.Upload, limit int64) error {
	r, err := http.NewRequest("POST", "/api/v1/services/1/sboms/ingest", bytes.NewReader(upload.Body))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", upload.Type)
	r.Header.Set("Idempotency-Key", "orders-42")
	_, err = ingest(r, limit)
	return err
}

func TestHuskyUploadBoundaries(t *testing.T) {
	data := sample("1.7", "1.4") + " \n"
	for _, tc := range []struct {
		body  string
		limit int64
		want  error
	}{
		{data, int64(len(data)), nil},
		{data, int64(len(data) - 1), errSize},
		{data + "{}", defaultSize, errFormat},
		{data + "x", defaultSize, errFormat},
	} {
		if got := prepareHuskyUpload(huskyUpload(tc.body), tc.limit); got != tc.want {
			t.Fatalf("limit %d: got %v, want %v", tc.limit, got, tc.want)
		}
	}
}

func BenchmarkHuskyIngest(b *testing.B) {
	for _, n := range []int{100, 10000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			var body strings.Builder
			body.WriteString(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[`)
			for i := range n {
				if i > 0 {
					body.WriteByte(',')
				}
				fmt.Fprintf(&body, `{"type":"library","name":"pkg%d","version":"1.0","bom-ref":"r%d","purl":"pkg:npm/pkg%d@1.0"}`, i, i, i)
			}
			body.WriteString("]}")
			upload := huskyUpload(body.String())
			b.ReportAllocs()
			for b.Loop() {
				if err := prepareHuskyUpload(upload, defaultSize); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
