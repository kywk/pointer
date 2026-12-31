package deployment

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
	"time"

	"pointer/server/internal/identity"
	"pointer/server/internal/inventory"
	"pointer/server/internal/platform"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

func image(c string) string { return "sha256:" + strings.Repeat(c, 64) }

func members(list ...any) []any {
	out := []any{}
	for i := 0; i+2 < len(list); i += 3 {
		out = append(out, map[string]any{"buildId": list[i], "imageDigest": list[i+1], "count": list[i+2]})
	}
	return out
}

func TestDeploymentRoutes(t *testing.T) {
	db := testdb.New(t)
	api := testapi.New(t, db, func(m *http.ServeMux, auth *identity.Server) {
		inventory.Register(m, auth, 1<<20)
		Register(m, auth, []string{"production"})
	})
	pay := api.Root.Create("teams", map[string]any{"name": "付款組"})
	ship := api.Root.Create("teams", map[string]any{"name": "物流組"})
	owner, developer := api.Member("owner", pay, "team_owner"), api.Member("developer", pay, "developer")
	other, security := api.Member("other", ship, "team_owner"), api.Account("security", map[string]any{"roles": []string{"system_admin", "security_admin"}})
	project := owner.Create("projects", map[string]any{"name": "商城", "teamId": pay})
	service := owner.Create("services", map[string]any{"name": "付款", "projectId": project})
	neighbour := owner.Create("services", map[string]any{"name": "退款", "projectId": project})
	path := fmt.Sprintf("services/%d/deployments", service)
	expect := func(value any, path, want string) {
		t.Helper()
		if got := testapi.Get(value, path); got != want {
			t.Errorf("%s is %s, want %s", path, got, want)
		}
	}
	credential := func(environment string) (int64, string) {
		secret := rand.Text() + rand.Text()
		id := security.Create("admin/credentials", map[string]any{"name": "cd-" + environment, "kind": "cd", "serviceId": service, "environment": environment, "secret": secret})
		return id, fmt.Sprintf("Bearer %d.%s", id, secret)
	}
	id, bearer := credential("production")
	_, foreign := credential("test")
	now := time.Now().UTC().Truncate(time.Second)
	hour := func(n int) string { return now.Add(time.Duration(n) * time.Hour).Format(time.RFC3339) }
	cd := api.Root
	snapshot := func(name string, n int, list []any) map[string]any {
		return map[string]any{"snapshotId": name, "environment": "production", "observedAt": hour(n), "complete": true, "members": list}
	}
	event := func(name, action, build, digest string, n int) map[string]any {
		return map[string]any{"eventId": name, "environment": "production", "observedAt": hour(n), "action": action, "buildId": build, "imageDigest": digest}
	}

	// Inventories of b14 and b15. b14 carries an image digest.
	for _, build := range []string{"b14", "b15"} {
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		form.WriteField("buildId", build)
		form.WriteField("version", "1."+build[2:])
		form.WriteField("historical", fmt.Sprint(build == "b14"))
		if build == "b14" {
			form.WriteField("imageDigest", image("a"))
		}
		part, _ := form.CreateFormFile("file", "bom.json")
		fmt.Fprintf(part, `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"bom-ref":"app","type":"application","name":%q}}}`, build)
		form.Close()
		owner.Do("POST", fmt.Sprintf("services/%d/sboms", service), testapi.Upload{Type: form.FormDataContentType(), Body: body.Bytes()}, 202, "Idempotency-Key", rand.Text())
	}
	platform.Drain(t.Context(), db, platform.Lane{"sbom.import": inventory.Import})

	// Only the credential of this service and environment may report.
	first := snapshot("rollout-1", -8, members("b14", image("a"), 2, "b15", image("b"), 8))
	cd.Do("POST", path+"/snapshots", first, 401)
	cd.Do("POST", path+"/snapshots", first, 403, "Authorization", foreign)
	cd.Do("POST", fmt.Sprintf("services/%d/deployments/snapshots", neighbour), first, 403, "Authorization", bearer)
	if left := testapi.Value[int](api, "SELECT count(*) FROM environment"); left != 0 {
		t.Errorf("a denied report created %d environments", left)
	}
	if denied := testapi.Value[int](api, "SELECT count(*) FROM audit_event WHERE action='cd.access' AND result='denied'"); denied != 3 {
		t.Errorf("%d denials in the audit", denied)
	}
	// Repeated denials are counted, not listed one by one.
	for n := range 3 {
		cd.Do("POST", path+"/snapshots", first, 401, "Authorization", fmt.Sprintf("Bearer %d.wrong", n+900))
	}
	if got := testapi.Value[string](api, "SELECT string_agg(result,' ' ORDER BY id) FROM audit_event WHERE action='cd.access' AND actor='anonymous'"); got != "denied denied×3" {
		t.Errorf("repeated denials are recorded as %q", got)
	}
	done := cd.Do("POST", path+"/snapshots", first, 200, "Authorization", bearer)
	expect(done, "state", "confirmed")
	expect(cd.Do("POST", path+"/snapshots", first, 200, "Authorization", bearer), "id", testapi.Get(done, "id"))
	first["complete"] = false
	expect(cd.Do("POST", path+"/snapshots", first, 409, "Authorization", bearer), "code", "report_conflict")
	for name, broken := range map[string]map[string]any{
		"duplicate_member":   snapshot("x-1", -7, members("b14", image("a"), 1, "b14", image("a"), 1)),
		"observed_in_future": snapshot("x-2", 1, members("b14", image("a"), 1)),
		"invalid":            snapshot("x-3", -7, members("b14", "latest", 1)),
	} {
		expect(cd.Do("POST", path+"/snapshots", broken, 422, "Authorization", bearer), "code", name)
	}
	cd.Do("POST", path+"/snapshots", snapshot("x-4", -7, members("b14", image("a"), -1)), 422, "Authorization", bearer)
	cd.Do("POST", path+"/events", event("x-5", "scale", "b14", image("a"), -7), 422, "Authorization", bearer)

	view := developer.Do("GET", path, nil, 200)
	expect(view, "items.0.production", "true")
	expect(view, "items.0.versions.0.count", "2")
	expect(view, "items.0.versions.0.version", "1.4")
	expect(view, "items.0.versions.1.count", "8")
	expect(view, "items.0.versions.0.gap", "<nil>")
	expect(view, "items.0.versions.1.gap", "digest_unverified")
	for _, hidden := range []string{path, path + "/reports"} {
		other.Do("GET", hidden, nil, 404)
		api.Root.Do("GET", hidden, nil, 404)
	}

	// A running build cannot be recorded as retired.
	build := testapi.Value[int64](api, "SELECT id FROM build WHERE name='b14'")
	retirement := fmt.Sprintf("builds/%d/retirement", build)
	expect(owner.Do("PUT", retirement, map[string]any{"version": 1, "retired": true, "evidence": "合成下架單"}, 409), "code", "still_deployed")

	// A person needs the right role, evidence and a key. CD evidence stays.
	manual := map[string]any{"environment": "Production", "observedAt": hour(-6), "complete": true, "evidence": "主控台截圖 42",
		"members": []any{map[string]any{"buildId": "b15", "count": 10}}}
	developer.Do("POST", path+"/manual", manual, 403, "Idempotency-Key", rand.Text())
	other.Do("POST", path+"/manual", manual, 404, "Idempotency-Key", rand.Text())
	owner.Do("POST", path+"/manual", manual, 422)
	expect(owner.Do("POST", path+"/manual", manual, 200, "Idempotency-Key", "manual-one"), "conflicts.0.code", "manual_cd")
	owner.Do("POST", path+"/manual", manual, 200, "Idempotency-Key", "manual-one")
	manual["evidence"] = ""
	owner.Do("POST", path+"/manual", manual, 422, "Idempotency-Key", rand.Text())
	view = owner.Do("GET", path, nil, 200)
	expect(view, "items.1.name", "missing")
	expect(view, "items.0.state", "unconfirmed")
	expect(view, "items.0.versions.0.buildId", "b14")

	// CD settles it. Then the old build can be retired, until it comes back.
	expect(cd.Do("POST", path+"/snapshots", snapshot("rollout-2", -5, members("b15", image("b"), 10)), 200, "Authorization", bearer), "state", "confirmed")
	owner.Do("PUT", retirement, map[string]any{"version": 1, "retired": true, "evidence": "合成下架單"}, 200)
	expect(cd.Do("POST", path+"/snapshots", snapshot("rollout-late", -7, members("b14", image("a"), 10)), 200, "Authorization", bearer), "state", "confirmed")
	if !testapi.Value[bool](api, "SELECT retired_at IS NOT NULL FROM build WHERE name='b14'") {
		t.Error("late old evidence reopened a retired build")
	}
	cd.Do("POST", path+"/events", event("back", "rollback", "b14", image("a"), -4), 200, "Authorization", bearer)
	if testapi.Value[bool](api, "SELECT retired_at IS NOT NULL FROM build WHERE name='b14'") {
		t.Error("a build that runs again is still retired")
	}

	// Versions without a matching inventory are gaps.
	cd.Do("POST", path+"/events", event("new", "deploy", "b16", image("c"), -3), 200, "Authorization", bearer)
	cd.Do("POST", path+"/snapshots", snapshot("rollout-3", -2, members("b14", image("d"), 1, "b16", image("c"), 9)), 200, "Authorization", bearer)
	view = owner.Do("GET", path, nil, 200)
	expect(view, "items.0.versions.0.gap", "digest_mismatch")
	expect(view, "items.0.versions.1.gap", "no_inventory")
	expect(view, "items.0.versions.1.risks", "<nil>")

	history := developer.Do("GET", path+"/reports?limit=100", nil, 200)
	expect(history, "total", "7")
	expect(history, "items.0.externalId", "rollout-3")
	expect(history, "items.6.credentialId", fmt.Sprint(id))
	expect(history, "items.5.source", "manual")
	expect(history, "items.5.evidence", "主控台截圖 42")
	expect(history, "items.5.externalId", "<nil>")

	// CD can precede CI. Filling in the artifact for identical SBOM bytes
	// must close the gap without creating another revision.
	jar := map[string]any{"buildId": "b17", "artifactType": "jar", "artifactDigest": image("e"), "count": 1, "deployedAt": hour(-2)}
	cd.Do("POST", path+"/snapshots", snapshot("jar", -1, []any{jar}), 200, "Authorization", bearer)
	readVersion := func() map[string]any {
		return owner.Do("GET", path, nil, 200)["items"].([]any)[0].(map[string]any)["versions"].([]any)[0].(map[string]any)
	}
	v := readVersion()
	expect(v, "gap", "no_inventory")
	expect(v, "artifactType", "jar")
	expect(v, "imageDigest", "<nil>")
	if v["deployedAt"] == nil || v["deployedAt"] == v["observedAt"] {
		t.Fatal("lost deployment time")
	}
	token := owner.Do("POST", fmt.Sprintf("services/%d/ingest-tokens", service), map[string]any{"name": "ci"}, 200)
	body := map[string]any{"buildId": "b17", "version": "1.7", "sbom": map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": map[string]any{"component": map[string]any{"type": "application", "name": "b17", "bom-ref": "app"}}}}
	ingest := func(status int) map[string]any {
		return cd.Do("POST", fmt.Sprintf("services/%d/sboms/ingest", service), body, status, "Authorization", "Bearer "+token["token"].(string))
	}
	accepted := ingest(202)
	platform.Drain(t.Context(), db, platform.Lane{"sbom.import": inventory.Import})
	expect(readVersion(), "gap", "digest_unverified")
	body["artifactType"], body["artifactDigest"] = "jar", image("e")
	expect(ingest(202), "sbomId", testapi.Get(accepted, "sbomId"))
	expect(readVersion(), "gap", "<nil>")
	body["artifactDigest"] = image("f")
	expect(ingest(409), "code", "build_mismatch")

	settings := fmt.Sprintf("services/%d/environments", service)
	second := fmt.Sprintf("services/%d/environments", neighbour)
	change := map[string]any{"name": "PRODUCTION", "production": false, "version": 1}
	other.Do("GET", settings, nil, 404)
	developer.Do("PUT", settings, change, 403)
	expect(developer.Do("GET", settings, nil, 200), "items.0.source", "inherited")
	testdb.Exec(t, db, `WITH v AS (INSERT INTO vulnerability(key) VALUES('CVE-2026-0001') RETURNING id),
 a AS (INSERT INTO alert(service_id,environment_id,vulnerability_id,urgency,kev,categories)
 SELECT e.service_id,e.id,v.id,'daily',false,'{}' FROM environment e,v WHERE e.service_id=$1 RETURNING id)
 INSERT INTO alert_version(alert_id,build_id,state) SELECT a.id,b.id,'affected' FROM a,build b WHERE b.name='b14'`, service)
	expect(owner.Do("PUT", settings, change, 200), "version", "2")
	owner.Do("PUT", settings, change, 409)
	if !testapi.Value[bool](api, "SELECT state='review' FROM alert WHERE environment_id IS NOT NULL") {
		t.Fatal("demotion did not immediately request review")
	}
	rotated := rand.Text() + rand.Text()
	security.Do("PUT", fmt.Sprintf("admin/credentials/%d", id), map[string]any{"version": 1, "secret": rotated}, 200)
	next := snapshot("after-change", 0, members("b15", image("b"), 10))
	cd.Do("POST", path+"/snapshots", next, 401, "Authorization", bearer)
	cd.Do("POST", path+"/snapshots", next, 200, "Authorization", fmt.Sprintf("Bearer %d.%s", id, rotated))
	expect(owner.Do("GET", path, nil, 200), "items.0.production", "false")
	if !testapi.Value[bool](api, "SELECT state='review' AND standing='affected' FROM alert WHERE environment_id IS NOT NULL") {
		t.Error("non-production evidence cleared a production case")
	}
	if !testapi.Value[bool](api, `SELECT count(*)=1 FROM audit_event WHERE action='environment.classify' AND actor LIKE 'account:%' AND result::jsonb @> '{"before":true,"after":false}'`) {
		t.Error("missing classification audit")
	}
	create := map[string]any{"name": "production", "production": true, "version": 0}
	owner.Do("PUT", second, create, 200)
	owner.Do("PUT", second, create, 409)
	expect(owner.Do("GET", second, nil, 200), "items.0.production", "true")
	expect(owner.Do("GET", settings, nil, 200), "items.0.source", "explicit")
	testdb.Exec(t, db, "UPDATE service SET disabled_at=now() WHERE id=$1", neighbour)
	owner.Do("PUT", second, map[string]any{"name": "uat", "production": false, "version": 0}, 404)
}

// Concurrent reports about one environment take turns, so no version is lost.
func TestConcurrentReports(t *testing.T) {
	db := testdb.New(t)
	api := testapi.New(t, db, func(m *http.ServeMux, auth *identity.Server) { Register(m, auth, nil) })
	team := api.Root.Create("teams", map[string]any{"name": "付款組"})
	owner := api.Member("owner", team, "team_owner")
	service := owner.Create("services", map[string]any{"name": "付款", "projectId": owner.Create("projects", map[string]any{"name": "商城", "teamId": team})})
	path := fmt.Sprintf("services/%d/deployments", service)
	t.Run("reports", func(t *testing.T) {
		for i := range 8 {
			t.Run("", func(t *testing.T) {
				t.Parallel()
				owner.Do("POST", path+"/manual", map[string]any{"environment": "test", "observedAt": time.Now().Add(-time.Duration(i) * time.Minute), "complete": false,
					"evidence": "合成", "members": []any{map[string]any{"buildId": fmt.Sprint("b", i), "count": 1}}}, 200, "Idempotency-Key", rand.Text())
			})
		}
	})
	view := owner.Do("GET", path, nil, 200)
	if n := len(view["items"].([]any)[0].(map[string]any)["versions"].([]any)); n != 8 {
		t.Errorf("%d of 8 versions survived", n)
	}
	if testapi.Get(view, "items.0.production") != "false" {
		t.Error("test counts as production")
	}
}
