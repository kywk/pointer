package recovery_test

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pointer/server/internal/identity"
	"pointer/server/internal/notification"
	"pointer/server/internal/recovery"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

type company struct {
	*testing.T
	api      *testapi.Server
	auth     *identity.Server
	sender   *notification.Sender
	slack    []string
	security *testapi.Client
}

func start(t *testing.T) *company {
	c := &company{T: t}
	c.api = testapi.New(t, testdb.New(t), func(m *http.ServeMux, auth *identity.Server) {
		c.auth = auth
		notification.Register(m, auth)
		notification.RegisterRecovery(m, auth)
		recovery.Register(m, auth)
	})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Text string }
		json.NewDecoder(r.Body).Decode(&in)
		c.slack = append(c.slack, strings.SplitN(in.Text, "\n", 2)[0])
		io.WriteString(w, `{"ok":true,"channel":"C1","ts":"1.2"}`)
	}))
	t.Cleanup(server.Close)
	c.sender = &notification.Sender{DB: c.api.DB, Auth: c.auth, Slack: server.URL + "/api", HTTP: server.Client()}
	c.security = c.api.Account("security", map[string]any{"roles": []string{"security_admin"}})
	slack := c.api.Root.Create("admin/credentials", map[string]any{"name": "slack", "kind": "slack", "secret": "xoxb-synthetic"})
	c.exec("UPDATE notification_setting SET slack_credential_id=$1", slack)
	return c
}

func (c *company) exec(sql string, args ...any) { c.Helper(); testdb.Exec(c.T, c.api.DB, sql, args...) }

func (c *company) is(query, want string, args ...any) {
	c.Helper()
	if got := testapi.Value[string](c.api, "SELECT coalesce(("+query+")::text,'')", args...); got != want {
		c.Errorf("got  %s\nwant %s", got, want)
	}
}

// waiting stores a delivery in the state in which the backup caught it.
func (c *company) waiting(name, target, state string, due time.Duration) int64 {
	c.Helper()
	return testapi.Value[int64](c.api, `WITH n AS (INSERT INTO notification(kind,occasion,audience_id) SELECT 'test',$1,id FROM audience WHERE kind='security' RETURNING id)
 INSERT INTO delivery(notification_id,channel,target,state,next_at,lease_until) SELECT id,'slack',$2,$3,CASE $3 WHEN 'pending' THEN now()+$4::interval END,CASE $3 WHEN 'sending' THEN now() END FROM n RETURNING id`,
		name, target, state, due)
}

func (c *company) deliver() {
	c.Helper()
	for {
		worked, err := c.sender.Next(c.Context())
		if err != nil {
			c.Fatal(err)
		}
		if !worked {
			return
		}
	}
}

func (c *company) copied() {
	c.exec("INSERT INTO backup_run(file,started_at) VALUES('x.dump',now()-interval '3 hours')")
	c.exec("UPDATE installation SET database='another'")
}

const states = "SELECT string_agg(concat_ws(' ',n.occasion,d.state,d.error),', ' ORDER BY d.id) FROM delivery d JOIN notification n ON n.id=d.notification_id WHERE n.kind='test'"

// S16: only what is still valid and provably unsent leaves by itself.
func TestRestoredDeliveriesWaitForProof(t *testing.T) {
	c := start(t)
	c.api.Root.Create("teams", map[string]any{"name": "付款組"})
	c.waiting("due", "C1", "pending", -150*time.Minute)
	c.waiting("begun", "C1", "sending", 0)
	c.waiting("later", "C1", "pending", -time.Hour)
	c.waiting("future", "C1", "pending", time.Hour)
	c.waiting("done", "C1", "sent", 0)
	// The reminder of a closed alert has no use any more.
	outdated := testapi.Value[int64](c.api, `WITH p AS (INSERT INTO project(name,team_id) SELECT 'p',min(id) FROM team RETURNING id), s AS (INSERT INTO service(name,project_id) SELECT 's',id FROM p RETURNING id),
 b AS (INSERT INTO build(service_id,name,version) SELECT id,'b1','1.4' FROM s RETURNING *), v AS (INSERT INTO vulnerability(key) VALUES('CVE-2026-1') RETURNING id), a AS (INSERT INTO alert(service_id,build_id,vulnerability_id,urgency,kev,categories,state,closed_at,waiting_since) SELECT b.service_id,b.id,v.id,'immediate',false,'{direct}','closed',now(),NULL FROM b,v RETURNING id),
 n AS (INSERT INTO notification(kind,occasion,audience_id,vulnerability_id,urgency) SELECT 'alert','old',audience.id,v.id,'immediate' FROM audience,v WHERE kind='security' RETURNING id),
 x AS (INSERT INTO notification_alert(notification_id,alert_id,event) SELECT n.id,a.id,'opened' FROM n,a)
 INSERT INTO delivery(notification_id,channel,target) SELECT id,'slack','C1' FROM n RETURNING id`)

	// The same database is no copy.
	if err := recovery.Guard(c.Context(), c.api.DB); err != nil {
		t.Fatal(err)
	}
	c.is("SELECT count(*) FROM recovery", "0")
	if _, err := recovery.Recover(c.Context(), c.api.DB, c.auth, nil); err == nil {
		t.Error("an original was recovered")
	}

	c.copied()
	if err := recovery.Guard(c.Context(), c.api.DB); err != nil {
		t.Fatal(err)
	}
	c.deliver()
	if len(c.slack) != 0 {
		t.Fatal(c.slack)
	}
	c.is(states, "due held restored, begun held restored, later held restored, future held restored, done sent")
	c.is("SELECT state||' '||error FROM delivery WHERE id=$1", "skipped no_longer_needed", outdated)
	c.is("SELECT count(*) FROM web_session", "0")
	c.is("SELECT string_agg(state,',') FROM backup_run", "restored")
	c.is("SELECT date_trunc('hour',started_at-data_at) FROM recovery", "03:00:00")
	c.is("SELECT count(*) FROM notification WHERE kind='recovery'", "1")

	// The time of the interruption proves two of them unsent.
	early, stopped := time.Now().Add(-4*time.Hour), time.Now().Add(-2*time.Hour)
	if _, err := recovery.Recover(c.Context(), c.api.DB, c.auth, &early); err == nil {
		t.Error("an interruption before the backup was accepted")
	}
	r, err := recovery.Recover(c.Context(), c.api.DB, c.auth, &stopped)
	if err != nil || r.Resumed != 2 || r.Outdated != 1 || r.Held != 2 {
		t.Fatal(r, err)
	}
	if r, err = recovery.Recover(c.Context(), c.api.DB, c.auth, nil); err != nil || r.Resumed != 2 || r.Held != 2 {
		t.Fatal(r, err)
	}
	other := stopped.Add(time.Minute)
	if _, err = recovery.Recover(c.Context(), c.api.DB, c.auth, &other); err == nil {
		t.Error("the time of the interruption was changed")
	}
	c.deliver()
	c.is(states, "due held restored, begun held restored, later sent, future pending, done sent")
}

func TestDecisions(t *testing.T) {
	c := start(t)
	resend, skip := c.waiting("one", "C1", "pending", -time.Hour), c.waiting("two", "C1", "sending", 0)
	c.exec("INSERT INTO backup_run(file) VALUES('x.dump')")
	// The sessions stay for this test.
	kept := testapi.Value[string](c.api, "SELECT jsonb_agg(w)::text FROM web_session w")
	c.exec("UPDATE installation SET database='another'")
	if err := recovery.Guard(c.Context(), c.api.DB); err != nil {
		t.Fatal(err)
	}
	c.exec("INSERT INTO web_session SELECT * FROM jsonb_populate_recordset(NULL::web_session,$1::text::jsonb)", kept)

	list := c.api.Root.Do("GET", "recovery/deliveries", nil, 200)["items"].([]any)
	if len(list) != 2 || testapi.Get(list[0], "id") != fmt.Sprint(skip) {
		t.Fatal(list)
	}
	version := list[1].(map[string]any)["version"]
	path := func(id int64) string { return fmt.Sprintf("recovery/deliveries/%d/decisions", id) }
	answer := map[string]any{"version": version, "decision": "resend", "reason": "收件人確認沒收到", "evidence": "郵件閘道紀錄"}
	c.security.Do("GET", "recovery/deliveries", nil, 403)
	c.security.Do("POST", path(resend), answer, 403)
	c.api.Root.Do("POST", path(resend), map[string]any{"version": version, "decision": "resend", "reason": "x", "evidence": " "}, 422)
	c.api.Root.Do("POST", path(resend), map[string]any{"version": 99, "decision": "resend", "reason": "x", "evidence": "x"}, 409)
	c.api.Root.Do("POST", fmt.Sprintf("deliveries/%d/retry", resend), map[string]any{"version": version}, 409)
	c.api.Root.Do("POST", path(resend), answer, 200)
	c.api.Root.Do("POST", path(resend), answer, 409)
	answer["decision"], answer["version"] = "skip", list[0].(map[string]any)["version"]
	c.api.Root.Do("POST", path(skip), answer, 200)
	c.deliver()
	c.is(states, "one sent, two skipped recovery_skipped")
	if got := c.api.Root.Do("GET", "recovery/deliveries?state=decided", nil, 200)["items"].([]any); len(got) != 2 || testapi.Get(got[1], "decision.evidence") != "郵件閘道紀錄" {
		t.Error(got)
	}
	c.is("SELECT string_agg(action,',' ORDER BY id) FROM audit_event WHERE action LIKE 'recovery.%'", "recovery.begin,recovery.resend,recovery.skip")
	state := c.api.Root.Do("GET", "recovery", nil, 200)
	if testapi.Get(state, "held") != "0" || testapi.Get(state, "overdue") != "true" {
		t.Error(state)
	}
}

// S14: a wrong master key fails before anything changes.
func TestWrongMasterKey(t *testing.T) {
	c := start(t)
	c.copied()
	master := make([]byte, 32)
	rand.Read(master)
	t.Setenv("MASTER_KEY", base64.StdEncoding.EncodeToString(master))
	wrong, err := identity.New(c.api.DB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = recovery.Recover(c.Context(), c.api.DB, wrong, nil); err == nil || !strings.Contains(err.Error(), "3 of 3") {
		t.Error(err)
	}
	c.is("SELECT count(*) FROM recovery", "0")
	if _, err = recovery.Recover(c.Context(), c.api.DB, c.auth, nil); err != nil {
		t.Error(err)
	}
}
