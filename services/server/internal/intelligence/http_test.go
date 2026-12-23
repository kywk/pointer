package intelligence

import (
	"fmt"
	"testing"

	"pointer/server/internal/platform"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

func TestSourceRoutes(t *testing.T) {
	c, s := setup(t)
	api := testapi.New(t, c.db, Register)
	team := api.Root.Create("teams", map[string]any{"name": "付款組"})
	reader := api.Member("reader", team, "viewer")
	security := api.Account("security", map[string]any{"roles": []string{"security_admin"}})
	want := func(value any, path, expected string) {
		t.Helper()
		if got := testapi.Get(value, path); got != expected {
			t.Errorf("%s is %s, want %s", path, got, expected)
		}
	}

	if _, err := c.db.Exec(t.Context(), "DELETE FROM source"); err != nil {
		t.Fatal(err)
	}
	input := map[string]any{"name": "合成 KEV", "kind": "kev", "url": s.url() + "/kev.json", "intervalMinutes": 5}
	reader.Do("POST", "sources", input, 403)
	security.Do("POST", "sources", input, 403)
	id := api.Root.Create("sources", input)
	api.Root.Do("POST", "sources", input, 409)
	path := fmt.Sprintf("sources/%d", id)
	s.set("/kev.json", `{"dateReleased":"2026-12-20T00:00:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2026-0001","vulnerabilityName":"帳本漏洞","dateAdded":"2026-12-01"}]}`)

	reader.Do("POST", path+"/sync", nil, 403)
	api.Root.Do("POST", path+"/sync", nil, 422)
	job := api.Root.Start(path+"/sync", nil)
	if again := api.Root.Start(path+"/sync", nil); again != job {
		t.Error("an active update was started twice")
	}
	platform.Drain(t.Context(), c.db, platform.Lane{"source.sync": c.Sync})
	want(api.Root.Do("GET", fmt.Sprintf("jobs/%d", job), nil, 200), "state", "succeeded")
	reader.Do("GET", fmt.Sprintf("jobs/%d", job), nil, 404)
	list := reader.Do("GET", "sources", nil, 200)
	want(list, "items.0.trust", "C")
	want(list, "items.0.lastRun.added", "1")
	want(reader.Do("GET", path+"/runs", nil, 200), "total", "1")

	// Overdue needs a missed interval and ends with the next success.
	want(reader.Do("GET", "sources?overdue=true", nil, 200), "total", "0")
	testdb.Exec(t, c.db, "UPDATE source SET last_success=now()-interval '8 minutes',active_since=now()-interval '1 hour'")
	want(reader.Do("GET", "sources?overdue=true", nil, 200), "total", "1")
	api.Root.Do("PUT", path, map[string]any{"version": 1, "enabled": true, "intervalMinutes": 60}, 200)
	api.Root.Do("PUT", path, map[string]any{"version": 1, "enabled": true, "intervalMinutes": 60}, 409)
	want(reader.Do("GET", "sources?overdue=true", nil, 200), "total", "0")
	api.Root.Do("PUT", path, map[string]any{"version": 2, "enabled": false, "intervalMinutes": 1}, 422)
	api.Root.Do("PUT", path, map[string]any{"version": 2, "enabled": false, "intervalMinutes": 60}, 200)
	api.Root.Do("POST", path+"/sync", nil, 409, "Idempotency-Key", "disabled-source")

	found := reader.Do("GET", "documents?q=%E6%BC%8F%E6%B4%9E&kind=kev", nil, 200)
	want(found, "total", "1")
	want(found, "items.0.vulnerabilities.0", "CVE-2026-0001")
	want(reader.Do("GET", "documents/"+testapi.Get(found, "items.0.id"), nil, 200), "revisions.0.current", "true")
	want(reader.Do("GET", "documents?vulnerability=CVE-2026-0002", nil, 200), "total", "0")
	reader.Do("GET", "documents/999", nil, 404)

	review := map[string]any{"level": "A", "reason": "官方目錄"}
	reader.Do("POST", path+"/trust-reviews", review, 403)
	reader.Do("GET", "trust-reviews", nil, 403)
	request := api.Root.Create(path+"/trust-reviews", review)
	api.Root.Do("POST", path+"/trust-reviews", review, 409)
	decide := fmt.Sprintf("trust-reviews/%d", request)
	api.Root.Do("PUT", decide, map[string]any{"approve": true}, 403)
	security.Do("PUT", decide, map[string]any{}, 422)
	security.Do("PUT", decide, map[string]any{"approve": true, "note": "已核對"}, 200)
	security.Do("PUT", decide, map[string]any{"approve": true}, 409)
	want(security.Do("GET", "trust-reviews?state=approved", nil, 200), "items.0.note", "已核對")
	want(reader.Do("GET", "sources", nil, 200), "items.0.trust", "A")
	if n := testdb.Value[int](t, c.db, "SELECT count(*) FROM job WHERE kind='match' AND (payload->'source')::bigint=$1", id); n != 1 {
		t.Errorf("%d matching jobs follow the review", n)
	}
}
