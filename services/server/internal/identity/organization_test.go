package identity_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"testing"
	"time"

	"pointer/server/internal/alerts"
	"pointer/server/internal/deployment"
	"pointer/server/internal/identity"
	"pointer/server/internal/inventory"
	"pointer/server/internal/matching"
	"pointer/server/internal/notification"
	"pointer/server/internal/overview"
	"pointer/server/internal/platform"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
	"pointer/server/internal/watch"
)

type object = map[string]any

// company has a payment and a shipping team, and somebody who owns both.
type company struct {
	*testing.T
	api                                        *testapi.Server
	owner, developer, shipping, both, security *testapi.Client
	pay, ship, project, service                int64
	sender                                     *notification.Sender
}

func start(t *testing.T) *company {
	c := &company{T: t}
	c.api = testapi.New(t, testdb.New(t), func(m *http.ServeMux, auth *identity.Server) {
		identity.RegisterOrganization(m, auth)
		inventory.Register(m, auth, 1<<20)
		deployment.Register(m, auth, []string{"production"})
		alerts.Register(m, auth)
		notification.Register(m, auth)
		overview.Register(m, auth)
		watch.Register(m, auth)
		c.sender = &notification.Sender{Auth: auth}
	})
	c.sender.DB = c.api.DB
	c.pay, c.ship = c.api.Root.Create("teams", object{"name": "付款組"}), c.api.Root.Create("teams", object{"name": "物流組"})
	person := func(name string, roles ...any) *testapi.Client {
		return c.api.Account(name, object{"email": name + "@company.example", "memberships": roles})
	}
	role := func(team int64, name string) any { return object{"teamId": team, "role": name} }
	c.owner, c.developer = person("owner", role(c.pay, "team_owner")), person("developer", role(c.pay, "developer"))
	c.shipping, c.both = person("shipping", role(c.ship, "team_owner")), person("both", role(c.pay, "team_owner"), role(c.ship, "team_owner"))
	c.security = c.api.Account("security", object{"roles": []string{"security_admin"}})
	c.project = c.owner.Create("projects", object{"name": "商城", "teamId": c.pay})
	c.service = c.owner.Create("services", object{"name": "付款", "projectId": c.project})
	return c
}

func (c *company) path(format string) string { return fmt.Sprintf(format, c.service) }

func (c *company) version(table string, id int64) int64 {
	c.Helper()
	return testapi.Value[int64](c.api, "SELECT version FROM "+table+" WHERE id=$1", id)
}

// state switches an item on or off as the given person.
func (c *company) state(who *testapi.Client, table string, id int64, enabled bool, status int) object {
	c.Helper()
	return who.Do("PUT", fmt.Sprintf("%ss/%d/state", table, id), object{"version": c.version(table, id), "enabled": enabled}, status)
}

func (c *company) wants(query, want string, args ...any) {
	c.Helper()
	if got := testapi.Value[string](c.api, "SELECT coalesce(("+query+")::text,'')", args...); got != want {
		c.Errorf("got  %s\nwant %s from %s", got, want, query)
	}
}

func (c *company) shows(who *testapi.Client, path, field, want string) {
	c.Helper()
	if got := testapi.Get(who.Do("GET", path, nil, 200), field); got != want {
		c.Errorf("%s of %s is %s, want %s", field, path, got, want)
	}
}

func (c *company) work() {
	c.Helper()
	platform.Drain(c.Context(), c.api.DB, platform.Lane{"sbom.import": inventory.Import, "match": matching.Match})
	c.wants("SELECT count(*) FROM job WHERE state<>'succeeded'", "0")
}

func (c *company) deploy(status int, builds ...string) {
	c.Helper()
	members := []any{}
	for _, name := range builds {
		members = append(members, object{"buildId": name, "count": 1})
	}
	c.owner.Do("POST", c.path("services/%d/deployments/manual"), object{"environment": "production", "complete": true, "observedAt": time.Now(),
		"evidence": "合成紀錄", "members": members}, status, "Idempotency-Key", rand.Text())
}

func (c *company) announce() {
	c.Helper()
	testdb.Exec(c.T, c.api.DB, "UPDATE notice SET created_at=created_at-interval '1 minute' WHERE handled_at IS NULL")
	if err := notification.Alone(c.Context(), c.api.DB, notification.Announce); err != nil {
		c.Fatal(err)
	}
}

func advisory(key, below string, score float64) testapi.Document {
	return testapi.Document{Source: "osv", ID: key, Title: key, Score: score, Package: "maven/org.example/ledger", Below: below}
}

const sent = `SELECT string_agg(concat_ws(' ',a.kind||coalesce(t.name,''),(SELECT string_agg(p.name,'+' ORDER BY p.name) FROM notification_recipient r JOIN account p ON p.id=r.account_id WHERE r.notification_id=n.id)),', ' ORDER BY n.id)
 FROM notification n JOIN audience a ON a.id=n.audience_id LEFT JOIN team t ON t.id=a.team_id`

func TestRename(t *testing.T) {
	c := start(t)
	c.owner.Create("services", object{"name": "退款", "projectId": c.project})
	for _, x := range []struct {
		table string
		id    int64
		who   *testapi.Client
	}{{"team", c.pay, c.api.Root}, {"project", c.project, c.owner}, {"service", c.service, c.owner}} {
		path := fmt.Sprintf("%ss/%d", x.table, x.id)
		x.who.Do("PUT", path, object{"version": 1, "name": "新名稱"}, 200)
		x.who.Do("PUT", path, object{"version": 1, "name": "又一個"}, 409)
		x.who.Do("PUT", path, object{"version": 2, "name": " "}, 422)
		c.wants("SELECT name||version FROM "+x.table+" WHERE id=$1", "新名稱2", x.id)
		c.wants("SELECT string_agg(target,',') FROM audit_event WHERE action=$1", fmt.Sprint(x.id), x.table+".rename")
	}
	c.owner.Do("PUT", c.path("services/%d"), object{"version": 2, "name": "退款"}, 409)
	c.developer.Do("PUT", c.path("services/%d"), object{"version": 2, "name": "x"}, 403)
	c.shipping.Do("PUT", c.path("services/%d"), object{"version": 2, "name": "x"}, 404)
	c.shipping.Do("PUT", fmt.Sprintf("projects/%d", c.project), object{"version": 2, "name": "x"}, 404)
	c.owner.Do("PUT", fmt.Sprintf("teams/%d", c.pay), object{"version": 2, "name": "x"}, 403)
}

func TestTransferNeedsBothSides(t *testing.T) {
	c := start(t)
	for _, path := range []string{c.path("services/%d/transfer"), fmt.Sprintf("projects/%d/transfer", c.project)} {
		move := func(who *testapi.Client, version int, team int64, status int) {
			t.Helper()
			who.Do("POST", path, object{"version": version, "teamId": team}, status)
		}
		move(c.owner, 1, c.ship, 403)
		move(c.shipping, 1, c.ship, 404)
		move(c.developer, 1, c.ship, 403)
		move(c.both, 1, c.pay, 422)
		move(c.both, 1, c.ship, 200)
		move(c.both, 1, c.pay, 409)
		move(c.api.Root, 2, c.pay, 200)
	}
	c.wants("SELECT string_agg(split_part(target,':',2),',' ORDER BY id) FROM audit_event WHERE action LIKE '%.transfer'", fmt.Sprintf("%[1]d>%[2]d,%[2]d>%[1]d,%[1]d>%[2]d,%[2]d>%[1]d", c.pay, c.ship))

	// The project moves alone. Whoever keeps a service in it still sees it.
	c.both.Do("POST", fmt.Sprintf("projects/%d/transfer", c.project), object{"version": 3, "teamId": c.ship}, 200)
	c.shows(c.owner, c.path("services/%d"), "team.name", "付款組")
	c.shows(c.owner, "projects", "items.0.team.name", "物流組")
	c.shipping.Do("GET", c.path("services/%d"), nil, 404)
}

func TestTransferHandsOverAlerts(t *testing.T) {
	c := start(t)
	c.api.Root.Do("PUT", "notification-settings", object{"version": 1, "mail": object{"host": "127.0.0.1", "port": 1, "security": "none", "username": "", "sender": "pointer@company.example", "credentialId": nil},
		"slackCredentialId": nil, "timeZone": "Asia/Taipei", "dailyAt": "09:00", "weeklyAt": "09:00", "weeklyDay": 1, "reminders": []any{object{"hours": 4, "to": "owners"}}}, 200)
	c.owner.Import(c.service, "b1", "ledger@1.4")
	c.api.Publish(advisory("CVE-2026-1", "2.0", 9.8))
	c.api.Publish(advisory("CVE-2026-2", "2.0", 9.8))
	c.work()
	act := func(who *testapi.Client, alert, version int, action string) {
		t.Helper()
		who.Do("POST", fmt.Sprintf("alerts/%d/actions", alert), object{"version": version, "action": action}, 200)
	}
	act(c.developer, 1, 1, "acknowledge")
	act(c.developer, 1, 2, "start")
	act(c.both, 2, 1, "acknowledge")
	c.announce()
	c.wants(sent+" WHERE a.kind='team'", "team付款組 both+developer+owner, team付款組 both+developer+owner")
	// The service's own setting still points at a mailbox of the former team.
	developer := testapi.Value[int64](c.api, "SELECT id FROM account WHERE name='developer'")
	c.owner.Do("PUT", c.path("notification-policies/service/%d"), object{"version": 0, "accounts": []int64{developer}, "mail": true, "mailboxes": []string{"old@company.example"}, "slackChannel": nil, "popups": true}, 200)
	c.owner.Do("PUT", c.path("services/%d/grants"), object{"version": 1, "teamIds": []int64{c.ship}}, 200)

	c.both.Do("POST", c.path("services/%d/transfer"), object{"version": 2, "teamId": c.ship}, 200)
	c.owner.Do("GET", c.path("services/%d"), nil, 404)
	c.developer.Do("GET", "alerts/1", nil, 404)
	c.shows(c.shipping, c.path("services/%d"), "canManage", "true")
	c.shows(c.shipping, "projects", "items.0.name", "商城")
	c.shows(c.shipping, c.path("services/%d/grants"), "total", "0")
	c.wants("SELECT string_agg(concat_ws(' ',a.state,p.name,a.waiting_since IS NOT NULL),', ' ORDER BY a.id) FROM alert a LEFT JOIN account p ON p.id=a.assignee_id", "open t, acknowledged both f")
	c.shows(c.shipping, "alerts/1/activities", "items.0.action", "released")
	c.shows(c.shipping, "alerts/1/activities", "items.0.detail.assignee", "developer")
	c.shows(c.shipping, "alerts/1/activities", "total", "4")

	// The new team hears about both alerts, and what waited for the old one stays.
	c.announce()
	c.wants(sent+" WHERE n.id>4", "team物流組 both+shipping, team物流組 both+shipping")
	c.wants("SELECT string_agg(DISTINCT d.target||' '||coalesce(delivery_obstacle(d.id),'due'),', ') FROM delivery d",
		"both@company.example due, both@company.example not_a_recipient, developer@company.example not_a_recipient, owner@company.example not_a_recipient, shipping@company.example due")
	testdb.Exec(t, c.api.DB, "UPDATE alert SET waiting_since=waiting_since-interval '5 hours' WHERE state='open'")
	testdb.Exec(t, c.api.DB, "UPDATE notice SET created_at=created_at-interval '4 hours 58 minutes'")
	if err := notification.Alone(t.Context(), c.api.DB, notification.Remind); err != nil {
		t.Fatal(err)
	}
	c.wants(sent+" WHERE n.kind='reminder'", "team物流組 both+shipping")
}

func TestDisabledServiceRests(t *testing.T) {
	c := start(t)
	c.owner.Import(c.service, "b1", "ledger@1.4")
	c.work()
	credential := c.api.Account("admin", object{"roles": []string{"system_admin", "security_admin"}}).
		Create("admin/credentials", object{"name": "cd", "kind": "cd", "serviceId": c.service, "environment": "production", "secret": "synthetic-synthetic-synthetic-synthetic"})
	c.deploy(200, "b1")
	refused := func(table string, id int64, who *testapi.Client, code string) {
		t.Helper()
		if got := testapi.Get(c.state(who, table, id, false, 409), "code"); got != code {
			t.Errorf("%s is refused as %s, want %s", table, got, code)
		}
	}
	refused("service", c.service, c.owner, "still_deployed")
	c.deploy(200)
	c.api.Publish(advisory("CVE-2026-1", "2.0", 9.8))
	c.work()
	refused("service", c.service, c.owner, "open_alerts")
	refused("project", c.project, c.owner, "active_services")
	refused("team", c.pay, c.api.Root, "active_projects")
	c.wants("SELECT string_agg(state,',') FROM alert", "open")
	c.developer.Do("PUT", c.path("services/%d/state"), object{"version": 1, "enabled": false}, 403)

	testdb.Exec(t, c.api.DB, "UPDATE alert SET state='closed',waiting_since=NULL,closed_at=now()")
	c.state(c.owner, "service", c.service, false, 200)
	c.owner.Do("PUT", c.path("services/%d/state"), object{"version": 1, "enabled": true}, 409)
	for _, who := range []*testapi.Client{c.owner, c.security} {
		c.shows(who, "services", "total", "0")
		c.shows(who, "overview", "inventory.services", "0")
		who.Do("GET", c.path("services/%d"), nil, 404)
	}
	c.shows(c.security, "overview", "teams", "[]")
	c.shows(c.owner, "organization/services?state=disabled", "items.0.name", "付款")
	c.shows(c.shipping, "organization/services?state=disabled", "total", "0")
	c.owner.Do("POST", c.path("services/%d/sboms"), testapi.Upload{Type: "multipart/form-data; boundary=x", Body: []byte("--x--")}, 404, "Idempotency-Key", rand.Text())
	c.owner.Do("PUT", c.path("services/%d/grants"), object{"version": 2, "teamIds": []int64{c.ship}}, 404)
	c.deploy(404, "b1")
	report := func(status int) {
		t.Helper()
		c.owner.Do("POST", c.path("services/%d/deployments/events"), object{"eventId": rand.Text(), "environment": "production", "action": "deploy", "buildId": "b1",
			"imageDigest": "sha256:" + fmt.Sprintf("%064d", 1), "observedAt": time.Now()}, status, "Authorization", fmt.Sprintf("Bearer %d.synthetic-synthetic-synthetic-synthetic", credential))
	}
	report(409)
	c.wants("SELECT string_agg(result,',') FROM audit_event WHERE action='cd.access'", "denied")

	// News during the rest reaches the service only when it returns.
	c.api.Publish(advisory("CVE-2026-2", "2.0", 9.8))
	c.api.Publish(advisory("CVE-2026-1", "1.0", 9.8))
	c.work()
	if err := matching.Reconcile(t.Context(), c.api.DB); err != nil {
		t.Fatal(err)
	}
	c.wants("SELECT count(*) FROM alert WHERE closed_at IS NULL", "0")
	c.state(c.owner, "project", c.project, false, 200)
	c.owner.Do("POST", "services", object{"name": "退款", "projectId": c.project}, 409)
	c.state(c.owner, "service", c.service, true, 409)
	c.state(c.owner, "project", c.project, true, 200)
	c.state(c.owner, "service", c.service, true, 200)
	c.shows(c.owner, c.path("services/%d"), "comparison", "pending")
	c.work()
	c.shows(c.owner, c.path("services/%d"), "comparison", "done")
	c.wants("SELECT string_agg(v.key||' '||a.state,', ' ORDER BY a.id) FROM alert a JOIN vulnerability v ON v.id=a.vulnerability_id", "CVE-2026-1 closed, CVE-2026-2 open")
	report(200)
}

// An upload that was allowed before the service was disabled must not slip in.
func TestDisablingWaitsForReports(t *testing.T) {
	c := start(t)
	tx, err := c.api.DB.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	for _, sql := range []string{"SELECT FROM service WHERE id=$1 FOR UPDATE", "UPDATE service SET disabled_at=now() WHERE id=$1"} {
		if _, err = tx.Exec(t.Context(), sql, c.service); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan struct{})
	go func() { defer close(done); c.deploy(409, "b1") }()
	for testapi.Value[int](c.api, "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'") == 0 {
		select {
		case <-done:
			t.Fatal("the report did not wait")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err = tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	<-done
	c.wants("SELECT count(*) FROM deployment_report", "0")
}

func TestDisabledTeam(t *testing.T) {
	c := start(t)
	c.owner.Import(c.service, "b1", "ledger@1.4")
	c.api.Publish(advisory("CVE-2026-1", "2.0", 9.8))
	c.work()
	c.owner.Do("PUT", c.path("services/%d/grants"), object{"version": 1, "teamIds": []int64{c.ship}}, 200)
	c.shipping.Do("POST", "alerts/1/actions", object{"version": 1, "action": "acknowledge"}, 200)
	c.shipping.Create("watchlists", object{"name": "帳本", "teamId": c.ship, "severity": "high", "notify": true, "terms": []any{}})
	c.shows(c.shipping, "teams/options", "items.0.name", "付款組")
	c.developer.Do("GET", "teams/options", nil, 403)

	c.state(c.api.Root, "team", c.ship, false, 200)
	c.shipping.Do("GET", c.path("services/%d"), nil, 404)
	c.wants("SELECT state||coalesce(assignee_id::text,'') FROM alert", "open")
	c.wants("SELECT string_agg(event,',' ORDER BY id) FROM notice", "opened,transferred")
	c.shows(c.owner, "teams/options", "total", "1")
	c.shows(c.api.Root, "teams", "total", "1")
	c.shows(c.shipping, "watchlists", "total", "0")
	if due, err := notification.Follow(t.Context(), c.api.DB); err != nil || due {
		t.Errorf("a list of the disabled team is due: %v %v", due, err)
	}
	c.owner.Do("PUT", c.path("services/%d/grants"), object{"version": 3, "teamIds": []int64{c.ship}}, 422)
	c.shipping.Do("POST", "projects", object{"name": "運送", "teamId": c.ship}, 409)
	c.api.Root.Do("POST", c.path("services/%d/transfer"), object{"version": 3, "teamId": c.ship}, 422)
	c.state(c.api.Root, "team", c.ship, true, 200)
	c.shipping.Do("GET", c.path("services/%d"), nil, 404)
	c.shows(c.shipping, "watchlists", "total", "1")
}
