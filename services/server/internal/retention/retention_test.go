package retention_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"pointer/server/internal/alerts"
	"pointer/server/internal/deployment"
	"pointer/server/internal/identity"
	"pointer/server/internal/intelligence"
	"pointer/server/internal/inventory"
	"pointer/server/internal/matching"
	"pointer/server/internal/platform"
	"pointer/server/internal/retention"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

type company struct {
	*testing.T
	api             *testapi.Server
	owner, security *testapi.Client
	project         int64
}

func start(t *testing.T) *company {
	api := testapi.New(t, testdb.New(t), func(m *http.ServeMux, auth *identity.Server) {
		intelligence.Register(m, auth)
		inventory.Register(m, auth, 1<<20)
		matching.Register(m, auth)
		deployment.Register(m, auth, []string{"production"})
		alerts.Register(m, auth)
		retention.Register(m, auth)
	})
	team := api.Root.Create("teams", map[string]any{"name": "付款組"})
	c := &company{T: t, api: api, owner: api.Member("owner", team, "team_owner"), security: api.Account("security", map[string]any{"roles": []string{"security_admin"}})}
	c.project = c.owner.Create("projects", map[string]any{"name": "商城", "teamId": team})
	return c
}

func (c *company) service(name string, builds ...string) int64 {
	id := c.owner.Create("services", map[string]any{"name": name, "projectId": c.project})
	for _, b := range builds {
		c.owner.Import(id, b, "web@2.0>ledger@1.4")
	}
	c.work()
	return id
}

func (c *company) work() {
	c.Helper()
	platform.Drain(c.Context(), c.api.DB, platform.Lane{"sbom.import": inventory.Import, "match": matching.Match})
}

func (c *company) clean() map[string]any {
	c.Helper()
	job := c.api.Root.Do("POST", "admin/retention/runs", nil, 202, "Idempotency-Key", rand.Text())["jobId"]
	platform.Drain(c.Context(), c.api.DB, platform.Lane{"retention.clean": retention.Clean})
	out := c.api.Root.Do("GET", fmt.Sprintf("jobs/%v", job), nil, 200)
	if out["state"] != "succeeded" {
		c.Fatal(out)
	}
	return out["result"].(map[string]any)
}

func (c *company) builds(service int64) string {
	return testapi.Value[string](c.api, "SELECT coalesce(string_agg(name||CASE WHEN revision_id IS NULL THEN '-' ELSE '' END,' ' ORDER BY id),'') FROM build WHERE service_id=$1", service)
}

func (c *company) is(got, want string) {
	c.Helper()
	if got != want {
		c.Errorf("got %q, want %q", got, want)
	}
}

func (c *company) exec(sql string, args ...any) { c.Helper(); testdb.Exec(c.T, c.api.DB, sql, args...) }

// S13: three reasons keep an old inventory, and the one without any goes.
func TestOldInventoriesStayWhileNeeded(t *testing.T) {
	c := start(t)
	deployed := c.service("部署中", "b1", "b2", "b3")
	c.owner.Do("POST", fmt.Sprintf("services/%d/deployments/manual", deployed), map[string]any{"environment": "production", "complete": true, "observedAt": time.Now().Add(-time.Minute), "evidence": "x",
		"members": []any{map[string]any{"buildId": "b1", "count": 1}}}, 200, "Idempotency-Key", rand.Text())
	held := c.service("稽核", "b1", "b2", "b3")
	c.security.Do("POST", "retention-holds", map[string]any{"serviceId": held, "build": "b9", "reason": "x"}, 404)
	c.owner.Do("POST", "retention-holds", map[string]any{"serviceId": held, "reason": "x"}, 403)
	hold := c.security.Create("retention-holds", map[string]any{"serviceId": held, "build": "b1", "reason": "年度稽核"})
	plain := c.service("一般", "b1", "b2")
	c.api.Publish(testapi.Document{Source: "osv", ID: "CVE-2026-1", Title: "Flaw", Score: 9.1, Package: "maven/org.example/ledger", Below: "1.5"})
	c.work()
	// Every build has an alert now. Only the one of the fourth service stays open.
	alarmed := c.service("告警", "b1", "b2")
	c.exec("UPDATE alert SET state='closed',closed_at=now(),waiting_since=NULL WHERE NOT (service_id=$1 AND coalesce(build_id,0)=(SELECT id FROM build WHERE service_id=$1 AND name='b1'))", alarmed)
	c.exec("INSERT INTO assessment_review(assessment_id,service_id,identity,vulnerability_id,basis,conclusion,rationale,reviewed_by) SELECT a.id,b.service_id,'x',a.vulnerability_id,'x','confirmed','x',1 FROM assessment a JOIN build b ON b.revision_id=a.revision_id WHERE b.service_id=$1 AND a.vulnerability_id IS NOT NULL", plain)
	if got := testapi.Value[string](c.api, "SELECT string_agg(x,',') FROM (SELECT DISTINCT build_needed(id) AS x FROM build ORDER BY 1) b"); got != "alert,deployed,hold,latest" {
		t.Fatal(got)
	}

	c.is(testapi.Get(c.clean(), "inventories"), "0")
	c.exec("UPDATE sbom_revision SET created_at=now()-interval '731 days'")
	result := c.clean()
	c.is(testapi.Get(result, "inventories"), "3")
	c.is(fmt.Sprint(result["kept"]), "map[alert:1 deployed:1 hold:1 latest:4]")
	// The names stay, as closed alerts mention them.
	c.is(c.builds(deployed), "b1 b2- b3")
	c.is(c.builds(held), "b1 b2- b3")
	c.is(c.builds(plain), "b1- b2")
	c.is(c.builds(alarmed), "b1 b2")
	if n := testapi.Value[int](c.api, "SELECT count(*) FROM assessment_review WHERE service_id=$1", plain); n != 2 {
		t.Errorf("%d reviews", n)
	}
	for _, id := range testapi.Value[[]int64](c.api, "SELECT array_agg(id) FROM alert") {
		c.owner.Do("GET", fmt.Sprintf("alerts/%d", id), nil, 200)
	}
	c.owner.Do("GET", fmt.Sprintf("services/%d/sboms", plain), nil, 200)

	c.security.Do("DELETE", fmt.Sprintf("retention-holds/%d", hold), nil, 200)
	c.is(testapi.Get(c.clean(), "inventories"), "1")
	c.is(c.builds(held), "b1- b2- b3")
	// A retracted case has no one left who mentions the build.
	c.exec("UPDATE alert SET closed_at=now()-interval '1826 days' WHERE service_id=$1", held)
	c.security.Do("POST", "retention-holds", map[string]any{"serviceId": plain, "reason": "調查", "expiresAt": time.Now().Add(time.Hour)}, 200)
	c.exec("UPDATE alert SET closed_at=now()-interval '1826 days' WHERE service_id=$1", plain)
	c.is(testapi.Get(c.clean(), "alerts"), "3")
	c.exec("UPDATE retention_hold SET expires_at=now()-interval '1 second'")
	c.is(testapi.Get(c.clean(), "alerts"), "2")
}

func TestOtherLimits(t *testing.T) {
	c := start(t)
	old := c.api.Publish(testapi.Document{Source: "news", Trust: "C", Kind: "article", ID: "1", Title: "Breach at vendor", Body: "secret sauce", CVEs: []string{"CVE-2026-2"}})
	c.api.Publish(testapi.Document{Source: "osv", ID: "CVE-2026-2", Title: "Flaw", Body: "long text", Score: 9.1})
	c.exec("UPDATE source SET kind='feed' WHERE name='news'")
	c.exec("UPDATE document_revision SET fetched_at=now()-interval '100 days'")
	limits := c.api.Root.Do("GET", "admin/retention", nil, 200)
	c.is(testapi.Get(c.clean(), "texts"), "0")
	// One publisher allows less than the rule.
	source := testapi.Value[int64](c.api, "SELECT id FROM source WHERE name='news'")
	change := map[string]any{}
	for _, name := range []string{"version", "inventories", "articles", "digests", "alerts", "audit", "notifications", "runs"} {
		change[name] = limits[name]
	}
	change["sources"] = []any{map[string]any{"id": source, "articles": 90}}
	c.security.Do("PUT", "admin/retention", change, 403)
	c.api.Root.Do("PUT", "admin/retention", change, 200)
	c.api.Root.Do("PUT", "admin/retention", change, 409)
	c.is(testapi.Get(c.clean(), "texts"), "1")
	c.is(testapi.Value[string](c.api, "SELECT concat_ws('|',r.title,r.body,length(r.raw),d.search @@ to_tsquery('english','sauce'),d.search @@ to_tsquery('english','breach'),r.url<>'') FROM document d JOIN document_revision r ON r.id=d.revision_id WHERE d.id=$1", old), "Breach at vendor||0|f|t|t")
	c.is(testapi.Get(c.clean(), "texts"), "0")

	c.exec("UPDATE document_revision SET fetched_at=now()-interval '1096 days'")
	c.exec("INSERT INTO audit_event(actor,action,target,result,happened_at) VALUES('x','x','1','success',now()-interval '1096 days'),('x','y','1','success',now()-interval '1094 days')")
	c.exec("INSERT INTO notification(kind,occasion,audience_id,created_at) SELECT 'test',x::text,(SELECT id FROM audience WHERE kind='system'),now()-interval '366 days' FROM generate_series(1,3) x")
	c.exec("INSERT INTO notification_recipient(account_id,notification_id,popup) SELECT 1,id,true FROM notification")
	c.exec("INSERT INTO delivery(notification_id,channel,target,state,next_at) SELECT id,'mail','a@example.com',CASE occasion WHEN '1' THEN 'sent' ELSE 'held' END,NULL FROM notification WHERE occasion<'3'")
	c.exec("INSERT INTO delivery_attempt(delivery_id,number) SELECT id,1 FROM delivery")
	c.exec("INSERT INTO job(kind,source_id,state,finished_at) SELECT 'source.sync',$1,'succeeded',now()-interval '91 days' FROM generate_series(1,3)", source)
	c.exec("INSERT INTO fetch_run(source_id,job_id,state,finished_at) SELECT source_id,id,'succeeded',finished_at FROM job WHERE kind='source.sync'")
	// Ended work of any kind goes unless a record still shows its state.
	c.exec("INSERT INTO job(kind,state,finished_at) SELECT kind,state,now()-interval '91 days' FROM unnest(ARRAY['sbom.import','bundle.import','ai.digest','ai.surface']) kind,unnest(ARRAY['succeeded','failed']) state")
	c.exec("INSERT INTO bundle_import(job_id,name,size,created_by) SELECT id,'x',1,1 FROM job WHERE kind='bundle.import' AND state='failed'")
	c.exec("INSERT INTO public_digest(job_id,kind,day,basis) SELECT id,'daily',current_date,'x' FROM job WHERE kind='ai.digest' AND state='failed'")
	c.exec("INSERT INTO surface_extraction(job_id,vulnerability_id,basis) SELECT id,(SELECT id FROM vulnerability WHERE key='CVE-2026-2'),'x' FROM job WHERE kind='ai.surface' AND state='failed'")
	result := c.clean()
	c.is(testapi.Value[string](c.api, "SELECT string_agg(kind||' '||state,',' ORDER BY kind) FROM job WHERE finished_at<now()-interval '90 days' AND kind<>'source.sync'"), "ai.digest failed,ai.surface failed,bundle.import failed")
	c.is(fmt.Sprintf("%v %v %v %v", result["articles"], result["notifications"], result["audit"], result["runs"]), "1 2 1 9")
	// The record of a vulnerability has no limit.
	c.is(testapi.Value[string](c.api, "SELECT concat((SELECT count(*) FROM document),(SELECT count(*) FROM vulnerability),(SELECT max(length(body)) FROM document_revision))"), "119")

	// One run a day starts by itself.
	c.exec("UPDATE retention_setting SET next_run=now()-interval '1 minute'")
	ctx, stop := context.WithCancel(t.Context())
	go retention.Schedule(ctx, c.api.DB)
	for range 50 {
		if testapi.Value[int](c.api, "SELECT count(*) FROM job WHERE kind='retention.clean' AND state='queued'") == 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	stop()
	c.is(testapi.Value[string](c.api, "SELECT (SELECT count(*) FROM job WHERE kind='retention.clean' AND state='queued')||' '||(next_run>now()+interval '23 hours') FROM retention_setting"), "1 true")
}

// The service can add to the audit trail, read it and update a result. Who did
// what and when stays.
func TestServiceAccountIsLimited(t *testing.T) {
	if os.Getenv("APP_PGUSER") == "" {
		t.Skip("APP_PGUSER is not set")
	}
	db := testdb.New(t)
	testdb.Exec(t, db, "INSERT INTO audit_event(actor,action,target,result,happened_at) SELECT 'x','x','1','success',now()-x*interval '1 day' FROM unnest(ARRAY[89,91]) x")
	for _, sql := range []string{"UPDATE audit_event SET actor='y'", "UPDATE audit_event SET result='y',happened_at=now()", "DELETE FROM audit_event", "TRUNCATE audit_event", "DELETE FROM flyway_schema_history",
		"CREATE TABLE x(id int)", "ALTER TABLE job ADD x int", "DROP TABLE job", "ALTER TABLE retention_setting DROP CONSTRAINT retention_setting_audit_check"} {
		var denied *pgconn.PgError
		if _, err := db.Exec(t.Context(), sql); !errors.As(err, &denied) || denied.Code != "42501" {
			t.Errorf("%s: %v", sql, err)
		}
	}
	testdb.Exec(t, db, "UPDATE audit_event SET result='success x2'")
	// A table of the caller cannot take the place of the real one.
	conn, err := db.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	var removed int
	if err := conn.QueryRow(t.Context(), "SELECT remove_audit_events(10)").Scan(&removed); err != nil || removed != 0 {
		t.Fatal(removed, err)
	}
	if _, err := conn.Exec(t.Context(), "CREATE TEMP TABLE retention_setting AS SELECT 0 AS audit; SET search_path=pg_temp,public; UPDATE public.retention_setting SET audit=90"); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(t.Context(), "SELECT public.remove_audit_events(10)").Scan(&removed); err != nil || removed != 1 {
		t.Error(removed, err)
	}
}
