package notification

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"pointer/server/internal/identity"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

// relay plays a mail server. The behavior applies to the next messages.
type relay struct {
	sync.Mutex
	port   int
	mode   string // Empty accepts, a number refuses, "drop" hangs up after the message.
	mails  []string
	routes []string
}

func startRelay(t *testing.T) *relay {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	r := &relay{port: l.Addr().(*net.TCPAddr).Port}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go r.serve(conn)
		}
	}()
	return r
}

func (r *relay) serve(conn net.Conn) {
	defer conn.Close()
	in := bufio.NewReader(conn)
	say := func(s string) { io.WriteString(conn, s+"\r\n") }
	say("220 relay")
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		r.Lock()
		mode := r.mode
		r.Unlock()
		switch word := strings.ToUpper(strings.Fields(line + " x")[0]); word {
		case "RCPT":
			if mode != "" && mode != "drop" {
				say(mode + " no internal words please")
				continue
			}
			r.Lock()
			r.routes = append(r.routes, strings.Trim(strings.TrimSpace(line[8:]), "<>"))
			r.Unlock()
			say("250 ok")
		case "DATA":
			say("354 go")
			var text strings.Builder
			for {
				line, err := in.ReadString('\n')
				if err != nil {
					return
				}
				if line == ".\r\n" {
					break
				}
				text.WriteString(line)
			}
			r.Lock()
			r.mails = append(r.mails, text.String())
			r.Unlock()
			if mode == "drop" {
				return
			}
			say("250 kept")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

// company has a payment team with an owner and a developer, a shipping team
// and one security administrator.
type company struct {
	*testing.T
	api                                *testapi.Server
	sender                             *Sender
	relay                              *relay
	slack                              []string // Text of each Slack message.
	slackAnswer                        string
	owner, developer, shipping, safety *testapi.Client
	pay, ship                          int64
	projects                           map[int64]int64
}

func start(t *testing.T) *company {
	c := &company{T: t, relay: startRelay(t), slackAnswer: `{"ok":true,"channel":"C1","ts":"1.2"}`, projects: map[int64]int64{}}
	var auth *identity.Server
	c.api = testapi.New(t, testdb.New(t), func(m *http.ServeMux, a *identity.Server) { auth = a; Register(m, a) })
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Channel, Text string }
		json.NewDecoder(r.Body).Decode(&in)
		if r.URL.Path != "/api/chat.postMessage" || r.Header.Get("Authorization") != "Bearer xoxb-synthetic" {
			t.Errorf("unexpected Slack call %s", r.URL.Path)
		}
		c.slack = append(c.slack, in.Channel+" "+in.Text)
		io.WriteString(w, c.slackAnswer)
	}))
	t.Cleanup(server.Close)
	c.sender = &Sender{DB: c.api.DB, Auth: auth, Slack: server.URL + "/api", HTTP: server.Client()}
	c.pay = c.api.Root.Create("teams", map[string]any{"name": "付款組"})
	c.ship = c.api.Root.Create("teams", map[string]any{"name": "物流組"})
	person := func(name string, team int64, role string) *testapi.Client {
		return c.api.Account(name, map[string]any{"email": name + "@company.example", "memberships": []any{map[string]any{"teamId": team, "role": role}}})
	}
	c.owner, c.developer, c.shipping = person("owner", c.pay, "team_owner"), person("developer", c.pay, "developer"), person("shipping", c.ship, "team_owner")
	c.safety = c.api.Account("safety", map[string]any{"roles": []string{"security_admin"}})
	return c
}

// channels turns on mail and Slack for the whole company.
func (c *company) channels() {
	c.Helper()
	slack := c.api.Root.Create("admin/credentials", map[string]any{"name": "slack", "kind": "slack", "secret": "xoxb-synthetic"})
	c.configure(map[string]any{"mail": map[string]any{"host": "127.0.0.1", "port": c.relay.port, "security": "none", "username": "", "sender": "pointer@company.example", "credentialId": nil},
		"slackCredentialId": slack})
}

func (c *company) configure(change map[string]any) {
	c.Helper()
	now := c.api.Root.Do("GET", "notification-settings", nil, 200)
	delete(now, "nextDaily")
	delete(now, "nextWeekly")
	for name, value := range change {
		now[name] = value
	}
	c.api.Root.Do("PUT", "notification-settings", now, 200)
}

func (c *company) service(name string, team any) int64 {
	c.Helper()
	return testapi.Value[int64](c.api, `WITH p AS (INSERT INTO project(name,team_id) VALUES('專案'||$1,coalesce($2,(SELECT min(id) FROM team))) RETURNING id)
 INSERT INTO service(name,project_id,owner_id) SELECT $1,id,$2 FROM p RETURNING id`, name, team)
}

// alert stores an alert with its notice, the way the alert module does.
func (c *company) alert(service int64, cve, urgency string) int64 {
	c.Helper()
	return testapi.Value[int64](c.api, `WITH v AS (INSERT INTO vulnerability(key) VALUES($2) ON CONFLICT (key) DO UPDATE SET version=vulnerability.version+1 RETURNING id),
 b AS (INSERT INTO build(service_id,name,version) VALUES($1,'b'||gen_random_uuid(),'1.4') RETURNING id),
 a AS (INSERT INTO alert(service_id,vulnerability_id,build_id,urgency,score,kev,categories) SELECT $1,v.id,b.id,$3,CASE $3 WHEN 'immediate' THEN 9.8 ELSE 7.5 END,false,'{direct}' FROM v,b RETURNING *),
 n AS (INSERT INTO notice(alert_id,event,urgency,score,kev,created_at) SELECT id,'opened',urgency,score,kev,opened_at FROM a) SELECT id FROM a`, service, cve, urgency)
}

func (c *company) run(steps ...step) {
	c.Helper()
	for _, s := range steps {
		if err := Alone(c.Context(), c.api.DB, s); err != nil {
			c.Fatal(err)
		}
	}
}

// announce lets the notices settle first.
func (c *company) announce() {
	c.Helper()
	testdb.Exec(c.T, c.api.DB, "UPDATE notice SET created_at=created_at-interval '3 seconds' WHERE handled_at IS NULL")
	testdb.Exec(c.T, c.api.DB, "UPDATE alert SET waiting_since=waiting_since-interval '3 seconds' WHERE waiting_since>now()-interval '1 second'")
	c.run(Announce)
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

func (c *company) wants(query, want string, args ...any) {
	c.Helper()
	if got := testapi.Value[string](c.api, "SELECT coalesce(("+query+"),'')", args...); got != want {
		c.Errorf("got  %s\nwant %s", got, want)
	}
}

// sent lists the notifications with audience, number of alerts and readers.
const sent = `SELECT string_agg(concat_ws(' ',n.kind,a.kind||coalesce(t.name,''),v.key,n.hours||'h',(SELECT count(*) FROM notification_alert WHERE notification_id=n.id),
 (SELECT string_agg(p.name,'+' ORDER BY p.name) FROM notification_recipient r JOIN account p ON p.id=r.account_id WHERE r.notification_id=n.id)),', ' ORDER BY n.id)
 FROM notification n JOIN audience a ON a.id=n.audience_id LEFT JOIN team t ON t.id=a.team_id LEFT JOIN vulnerability v ON v.id=n.vulnerability_id`

const outside = "SELECT string_agg(concat_ws(' ',channel,target,state,error),', ' ORDER BY notification_id,channel,target) FROM delivery"

func TestRoundups(t *testing.T) {
	c := start(t)
	teams := []int64{c.pay, c.ship}
	for i := range 3 {
		teams = append(teams, c.api.Root.Create("teams", map[string]any{"name": fmt.Sprint("團隊", i)}))
	}
	for i := range 30 {
		c.alert(c.service(fmt.Sprint("服務", i), teams[i%5]), "CVE-2026-1", "immediate")
	}
	c.run(Announce)
	c.wants(sent, "") // Matching may still find more services.
	c.announce()
	c.announce()
	c.wants("SELECT string_agg(k||' '||n,', ' ORDER BY k,n) FROM (SELECT a.kind AS k,count(x.alert_id) AS n FROM notification n JOIN audience a ON a.id=n.audience_id JOIN notification_alert x ON x.notification_id=n.id GROUP BY n.id,a.kind) q",
		"security 30, team 6, team 6, team 6, team 6, team 6")

	// Only urgent news goes out at once. Services without an owner reach security.
	c.alert(c.service("無主", nil), "CVE-2026-2", "immediate")
	c.alert(c.service("普通", c.pay), "CVE-2026-3", "daily")
	c.announce()
	c.wants(sent+" WHERE v.key<>'CVE-2026-1'", "alert security CVE-2026-2 1 safety")

	list := c.shipping.Do("GET", "notifications", nil, 200)
	if got := testapi.Get(list, "total") + testapi.Get(list, "items.0.alerts"); got != "16" {
		t.Errorf("shipping reads %s", got)
	}
	id := testapi.Get(list, "items.0.id")
	view := c.shipping.Do("GET", "notifications/"+id, nil, 200)
	if got := testapi.Get(view, "alerts.0.service.name"); got != "服務1" {
		t.Errorf("the first alert concerns %s", got)
	}
	c.owner.Do("GET", "notifications/"+id, nil, 404)
	c.owner.Do("PUT", "notifications/"+id+"/read", map[string]any{"read": true}, 404)
	c.api.Root.Do("GET", "notifications/"+id, nil, 404)

	// Reading is personal and changes no alert.
	unread := func(who *testapi.Client) string {
		return testapi.Get(who.Do("GET", "notifications/status", nil, 200), "unread")
	}
	mine := testapi.Get(c.developer.Do("GET", "notifications", nil, 200), "items.0.id")
	c.developer.Do("PUT", "notifications/"+mine+"/read", map[string]any{"read": true}, 200)
	if got := unread(c.developer) + unread(c.owner); got != "01" {
		t.Errorf("unread %s", got)
	}
	c.wants("SELECT string_agg(DISTINCT state,',') FROM alert", "open")
	popups := c.owner.Do("POST", "notifications/popups", map[string]any{}, 200)
	if got := testapi.Get(popups, "total") + testapi.Get(popups, "items.0.vulnerability.key") + testapi.Get(popups, "items.0.alerts"); got != "1CVE-2026-1<nil>" {
		t.Errorf("popups %s", got)
	}
	if again := testapi.Get(c.owner.Do("POST", "notifications/popups", map[string]any{}, 200), "total"); again != "0" {
		t.Errorf("%s popups appear twice", again)
	}
}

func TestServiceSetting(t *testing.T) {
	c := start(t)
	c.channels()
	helpers := c.api.Root.Create("teams", map[string]any{"name": "收單支援組"})
	guest := c.api.Account("guest", map[string]any{"memberships": []any{map[string]any{"teamId": helpers, "role": "viewer"}}})
	id := func(name string) int64 {
		return testapi.Value[int64](c.api, "SELECT id FROM account WHERE name=$1", name)
	}
	usual, special := c.service("帳務", c.pay), c.service("收單", c.pay)
	testdb.Exec(t, c.api.DB, "INSERT INTO service_grant VALUES($1,$2)", special, helpers)
	path := fmt.Sprintf("notification-policies/service/%d", special)
	setting := func(version int, accounts ...int64) map[string]any {
		return map[string]any{"version": version, "accounts": accounts, "mail": true, "mailboxes": []string{"Acquiring@company.example"}, "slackChannel": "C0PAY", "popups": false}
	}
	view := c.owner.Do("GET", path, nil, 200)
	if got := testapi.Get(view, "inherited") + testapi.Get(view, "version"); got != "true0" {
		t.Errorf("new setting %s", got)
	}
	guest.Do("GET", path, nil, 403)
	c.shipping.Do("GET", path, nil, 404)
	c.developer.Do("PUT", path, setting(0, id("guest")), 403)
	c.owner.Do("PUT", path, setting(0), 422)
	c.owner.Do("PUT", path, setting(0, id("shipping")), 422)
	c.owner.Do("PUT", path, setting(0, id("guest")), 200)
	c.owner.Do("PUT", path, setting(0, id("guest")), 409)
	c.owner.Do("PUT", fmt.Sprintf("notification-policies/team/%d", c.ship), setting(1), 403)
	c.owner.Do("PUT", "notification-policies/security/1", setting(1), 403)
	c.alert(usual, "CVE-2026-1", "immediate")
	c.alert(special, "CVE-2026-1", "immediate")
	c.announce()
	c.wants(sent, "alert team付款組 CVE-2026-1 1 developer+owner, alert security CVE-2026-1 2 safety, alert service CVE-2026-1 1 guest")
	c.deliver()
	c.wants(outside, "mail developer@company.example sent, mail owner@company.example sent, mail acquiring@company.example sent, slack C0PAY sent")
	if n := testapi.Get(guest.Do("GET", "notifications/status", nil, 200), "popups"); n != "0" {
		t.Errorf("%s popups in spite of the setting", n)
	}

	// Outside, only the public identifier, the severity and the link appear.
	letter, _ := mail.ReadMessage(strings.NewReader(c.relay.mails[0]))
	subject, _ := new(mime.WordDecoder).DecodeHeader(letter.Header.Get("Subject"))
	body, _ := io.ReadAll(base64.NewDecoder(base64.StdEncoding, letter.Body))
	if want := "[Pointer] CVE-2026-1 （重大，CVSS 9.8）"; subject != want || string(body) != "CVE-2026-1 （重大，CVSS 9.8）\n登入 Pointer 查看內容：https://pointer.test/notifications/1\n" {
		t.Errorf("mail: %s\n%s", subject, body)
	}
	if want := "C0PAY [Pointer] CVE-2026-1 （重大，CVSS 9.8）\n登入 Pointer 查看內容：https://pointer.test/notifications/3\n"; !slices.Equal(c.slack, []string{want}) {
		t.Errorf("slack: %q", c.slack)
	}

	// People who lost access hear nothing, and a service can follow its team again.
	version := int(testapi.Value[int64](c.api, "SELECT version FROM audience WHERE service_id=$1", special))
	c.owner.Do("DELETE", path, map[string]any{"version": version}, 200)
	c.alert(special, "CVE-2026-2", "immediate")
	c.announce()
	c.wants(sent+" WHERE v.key='CVE-2026-2'", "alert team付款組 CVE-2026-2 1 developer+owner, alert security CVE-2026-2 1 safety")
}

func TestRetries(t *testing.T) {
	c := start(t)
	c.channels()
	path := fmt.Sprintf("notification-policies/team/%d", c.pay)
	view := c.owner.Do("GET", path, nil, 200)
	c.owner.Do("PUT", path, map[string]any{"version": view["version"], "accounts": []int64{}, "mail": true, "mailboxes": []string{}, "slackChannel": "C0PAY", "popups": true}, 200)
	alert := c.alert(c.service("帳務", c.pay), "CVE-2026-1", "immediate")
	c.slackAnswer = `{"ok":false,"error":"channel_not_found"}`
	c.announce()
	c.deliver()
	delivery := testapi.Value[int64](c.api, "SELECT id FROM delivery WHERE channel='slack'")
	var pauses []int
	for testapi.Value[string](c.api, "SELECT state FROM delivery WHERE id=$1", delivery) == "pending" {
		pauses = append(pauses, testapi.Value[int](c.api, "SELECT round(extract(epoch FROM next_at-now())/60)::int FROM delivery WHERE id=$1", delivery))
		testdb.Exec(t, c.api.DB, "UPDATE delivery SET next_at=now() WHERE state='pending'")
		c.deliver()
	}
	if !slices.Equal(pauses, []int{1, 5, 15, 30, 60}) || len(c.slack) != 6 || len(c.relay.mails) != 2 {
		t.Errorf("pauses %v, %d Slack tries, %d mails", pauses, len(c.slack), len(c.relay.mails))
	}
	c.wants(outside+" WHERE channel='slack'", "slack C0PAY failed channel_not_found")
	c.wants(sent+" WHERE n.kind='channel'", "channel system 0 root")

	// Only the failed channel starts again, by hand.
	retry := fmt.Sprintf("deliveries/%d", delivery)
	c.owner.Do("GET", retry, nil, 403)
	list := c.api.Root.Do("GET", "deliveries?state=problem", nil, 200)
	if got := testapi.Get(list, "total") + testapi.Get(list, "items.0.vulnerability"); got != "1CVE-2026-1" {
		t.Errorf("problems: %s", got)
	}
	version := c.api.Root.Do("GET", retry, nil, 200)["version"]
	c.slackAnswer = `{"ok":true,"channel":"C0PAY","ts":"17.1"}`
	c.api.Root.Do("POST", retry+"/retry", map[string]any{"version": version}, 200)
	c.api.Root.Do("POST", retry+"/retry", map[string]any{"version": version}, 409)
	c.deliver()
	view = c.api.Root.Do("GET", retry, nil, 200)
	if got := testapi.Get(view, "state") + testapi.Get(view, "attempts") + testapi.Get(view, "receipt") + testapi.Get(view, "tries.6.startedBy"); got != "sent7C0PAY:17.1root" || len(c.relay.mails) != 2 {
		t.Errorf("after the retry: %s, %d mails", got, len(c.relay.mails))
	}

	// A refusal is final for no channel, a lost answer for all of them.
	c.relay.mode = "550"
	c.alert(c.service("收單", c.pay), "CVE-2026-2", "immediate")
	c.announce()
	c.deliver()
	c.wants("SELECT string_agg(DISTINCT state||' '||error,', ') FROM delivery WHERE channel='mail' AND state<>'sent'", "pending smtp_550")
	c.relay.mode = "drop"
	testdb.Exec(t, c.api.DB, "UPDATE delivery SET next_at=now() WHERE state='pending'")
	c.deliver()
	c.wants("SELECT string_agg(DISTINCT state||' '||error,', ') FROM delivery WHERE channel='mail' AND state<>'sent'", "unknown connection_lost")

	// Slack wrote every request, including refusals. SMTP only wrote the
	// message after RCPT succeeded, even when the final answer was lost.
	c.wants(`SELECT count(*)::text FROM delivery_attempt
 WHERE (dispatched_at IS NULL) <> coalesce(error='smtp_550',false)`, "0")

	// A finished alert is not announced late.
	c.relay.mode = ""
	c.slackAnswer = `{"ok":false,"error":"ratelimited"}`
	third := c.alert(c.service("退款", c.pay), "CVE-2026-3", "immediate")
	c.announce()
	c.deliver()
	testdb.Exec(t, c.api.DB, "UPDATE alert SET state='closed',closed_at=now(),waiting_since=NULL WHERE id=$1", third)
	testdb.Exec(t, c.api.DB, "UPDATE delivery SET next_at=now() WHERE state='pending'")
	c.deliver()
	c.wants(outside+" WHERE channel='slack' AND state='skipped'", "slack C0PAY skipped no_longer_needed")

	// A worker that vanished may have sent the message.
	testdb.Exec(t, c.api.DB, "UPDATE delivery SET state='sending',lease_until=now()-interval '1 second' WHERE id=$1", delivery)
	c.deliver()
	c.wants(outside+" WHERE id=$1", "slack C0PAY unknown interrupted", delivery)
	c.wants("SELECT string_agg(DISTINCT state,',') FROM alert WHERE id=$1", "open", alert)
}

func TestReminders(t *testing.T) {
	c := start(t)
	c.channels()
	first, second := c.alert(c.service("帳務", c.pay), "CVE-2026-1", "immediate"), c.alert(c.service("收單", c.pay), "CVE-2026-1", "immediate")
	c.alert(c.service("普通", c.pay), "CVE-2026-9", "daily")
	c.announce()
	later := func(hours int) {
		t.Helper()
		testdb.Exec(t, c.api.DB, "UPDATE alert SET waiting_since=waiting_since-$1*interval '1 hour' WHERE state='open'", hours)
		testdb.Exec(t, c.api.DB, "UPDATE notice SET created_at=created_at-$1*interval '1 hour'", hours)
		testdb.Exec(t, c.api.DB, "UPDATE alert_reminder SET since=since-$1*interval '1 hour'", hours)
		c.run(Remind)
		c.run(Remind)
	}
	reminders := sent + " WHERE n.kind='reminder'"
	later(3)
	c.wants(reminders, "")
	later(1)
	c.wants(reminders, "reminder team付款組 CVE-2026-1 4h 2 owner")
	// Everybody reads it, which does not count as taking over.
	testdb.Exec(t, c.api.DB, "UPDATE notification_recipient SET read_at=now()")
	testdb.Exec(t, c.api.DB, "UPDATE alert SET state='acknowledged',waiting_since=NULL WHERE id=$1", first)
	later(20)
	four := "reminder team付款組 CVE-2026-1 4h 2 owner, reminder security CVE-2026-1 24h 1 safety"
	c.wants(reminders, four)
	c.safety.Do("PUT", "notification-policies/management/1", map[string]any{"version": 1, "mail": true, "mailboxes": []string{"board@company.example"}, "slackChannel": nil, "popups": true,
		"accounts": []int64{testapi.Value[int64](c.api, "SELECT id FROM account WHERE name='shipping'")}}, 200)
	later(24)
	c.wants(reminders, four+", reminder management CVE-2026-1 48h 1 shipping")
	// The manager learns the public part and nothing about the service.
	id := testapi.Get(c.shipping.Do("GET", "notifications", nil, 200), "items.0.id")
	view := c.shipping.Do("GET", "notifications/"+id, nil, 200)
	if got := testapi.Get(view, "vulnerability.key") + testapi.Get(view, "alerts.0"); got != "CVE-2026-1missing" {
		t.Errorf("the manager sees %s", got)
	}
	testdb.Exec(t, c.api.DB, "UPDATE alert SET state='acknowledged',waiting_since=NULL WHERE id=$1", second)
	c.deliver()
	c.wants(outside+" WHERE target='board@company.example'", "mail board@company.example skipped no_longer_needed")

	// An alert that turns critical late starts its own clock.
	late := c.alert(c.service("晚升級", c.pay), "CVE-2026-5", "daily")
	testdb.Exec(t, c.api.DB, "UPDATE alert SET waiting_since=now()-interval '90 hours' WHERE id=$1", late)
	testdb.Exec(t, c.api.DB, "UPDATE notice SET created_at=now()-interval '90 hours' WHERE alert_id=$1", late)
	testdb.Exec(t, c.api.DB, "WITH a AS (UPDATE alert SET urgency='immediate',kev=true WHERE id=$1 RETURNING *) INSERT INTO notice(alert_id,event,urgency,score,kev) SELECT id,'raised',urgency,score,kev FROM a", late)
	c.run(Remind)
	c.wants(sent+" WHERE v.key='CVE-2026-5'", "")
	c.configure(map[string]any{"reminders": []any{map[string]any{"hours": 2, "to": "team"}}})
	later(2)
	c.wants(sent+" WHERE v.key='CVE-2026-5' AND n.kind='reminder'", "reminder team付款組 CVE-2026-5 2h 1 developer+owner")
	c.configure(map[string]any{"reminders": []any{}})
	c.alert(c.service("停用提醒", c.pay), "CVE-2026-6", "immediate")
	later(100)
	c.wants(sent+" WHERE v.key='CVE-2026-6' AND n.kind='reminder'", "")
}

func TestNextDigest(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, x := range []struct {
		after, zone, clock string
		weekday            int
		want               string
	}{
		{"2026-12-21T00:59:59Z", "Asia/Taipei", "09:00", -1, "2026-12-21T01:00:00Z"},
		{"2026-12-21T01:00:00Z", "Asia/Taipei", "09:00", -1, "2026-12-22T01:00:00Z"},
		{"2026-12-21T00:59:59Z", "Asia/Taipei", "09:00", 1, "2026-12-21T01:00:00Z"},
		{"2026-12-21T01:00:00Z", "Asia/Taipei", "09:00", 1, "2026-12-28T01:00:00Z"},
		{"2027-03-13T15:00:00Z", "America/New_York", "09:00", -1, "2027-03-14T13:00:00Z"},
		{"2027-03-14T06:00:00Z", "America/New_York", "02:30", -1, "2027-03-14T06:30:00Z"},
	} {
		got, err := next(at(x.after), x.zone, x.clock, x.weekday)
		if err != nil || !got.Equal(at(x.want)) {
			t.Errorf("after %s in %s at %s: %s, want %s (%v)", x.after, x.zone, x.clock, got.UTC().Format(time.RFC3339), x.want, err)
		}
	}
}

func TestDigests(t *testing.T) {
	c := start(t)
	c.channels()
	high, urgent := c.alert(c.service("帳務", c.pay), "CVE-2026-1", "daily"), c.alert(c.service("運費", c.ship), "CVE-2026-2", "immediate")
	done := c.alert(c.service("收單", c.pay), "CVE-2026-3", "daily")
	testdb.Exec(t, c.api.DB, "UPDATE alert SET state='closed',waiting_since=NULL,closed_at=now()-interval '1 minute',opened_at=now()-interval '9 days' WHERE id=$1", done)
	testdb.Exec(t, c.api.DB, "UPDATE alert SET opened_at=now()-interval '1 hour' WHERE id=ANY($1)", []int64{high, urgent})
	digests := sent + " WHERE n.kind IN ('daily','weekly')"
	c.run(Digest)
	c.wants(digests, "")
	testdb.Exec(t, c.api.DB, "UPDATE notification_setting SET next_daily=now(),next_weekly=now()")
	c.run(Digest)
	c.run(Digest)
	c.wants(digests, "daily security 0 safety, daily team付款組 0 developer+owner, daily team物流組 0 shipping, weekly security 0 safety, weekly team付款組 0 developer+owner, weekly team物流組 0 shipping")
	open := func(who *testapi.Client, kind string) map[string]any {
		t.Helper()
		id := testapi.Get(who.Do("GET", "notifications?kind="+kind, nil, 200), "items.0.id")
		return who.Do("GET", "notifications/"+id, nil, 200)["digest"].(map[string]any)
	}
	spell := func(d map[string]any) string {
		return fmt.Sprint(d["opened"], d["closed"], d["unfinished"], len(d["fresh"].([]any)), len(d["pending"].([]any)), len(d["trend"].([]any)))
	}
	for _, x := range []struct {
		who        *testapi.Client
		kind, want string
	}{{c.owner, "daily", "1 1 1 1 1 0"}, {c.shipping, "daily", "1 0 1 0 1 0"}, {c.safety, "daily", "2 1 2 1 2 0"}, {c.safety, "weekly", "2 1 2 1 2 8"}, {c.owner, "weekly", "1 1 1 1 1 8"}} {
		if got := spell(open(x.who, x.kind)); got != x.want {
			t.Errorf("%s digest: %s, want %s", x.kind, got, x.want)
		}
	}
	c.deliver()
	for _, m := range c.relay.mails {
		if strings.Contains(m, "帳務") || strings.Contains(m, "CVE") {
			t.Error("a digest mail tells too much")
		}
	}

	// A new time applies to the next digest. Repeating the settings changes nothing.
	before := c.api.Root.Do("GET", "notification-settings", nil, 200)
	c.configure(nil)
	c.configure(map[string]any{"timeZone": "Europe/Berlin", "dailyAt": "07:30"})
	after := c.api.Root.Do("GET", "notification-settings", nil, 200)
	if after["nextWeekly"] == before["nextWeekly"] || after["nextDaily"] == before["nextDaily"] {
		t.Error("the schedule did not move")
	}
	bad := func(change map[string]any) {
		t.Helper()
		now := c.api.Root.Do("GET", "notification-settings", nil, 200)
		delete(now, "nextDaily")
		delete(now, "nextWeekly")
		for name, value := range change {
			now[name] = value
		}
		c.api.Root.Do("PUT", "notification-settings", now, 422)
	}
	bad(map[string]any{"timeZone": "Mars/Base"})
	bad(map[string]any{"dailyAt": "25:00"})
	bad(map[string]any{"reminders": []any{map[string]any{"hours": 4, "to": "everyone"}}})
	bad(map[string]any{"slackCredentialId": 999})
	bad(map[string]any{"mail": map[string]any{"host": "mail", "port": 25, "security": "none", "username": "pointer", "sender": "a@b.example", "credentialId": 1}})
	c.owner.Do("GET", "notification-settings", nil, 403)
}

func TestHeadlines(t *testing.T) {
	c := start(t)
	revise := func(source, trust, kind, cve string, score any, published, fetched string) {
		t.Helper()
		testdb.Exec(t, c.api.DB, `WITH s AS (INSERT INTO source(name,kind,url,trust,interval_minutes) VALUES($1,'osv','https://'||$1,$2,60) ON CONFLICT (name) DO UPDATE SET trust=excluded.trust RETURNING id),
 d AS (INSERT INTO document(source_id,external_id,kind) SELECT id,$4,$3 FROM s ON CONFLICT (source_id,external_id) DO UPDATE SET kind=excluded.kind RETURNING id),
 r AS (INSERT INTO document_revision(document_id,digest,title,body,url,raw,published_at,fetched_at) SELECT id,sha256(gen_random_uuid()::text::bytea),$4,'','https://x.example','{}',now()-$6::interval,now()-$7::interval FROM d RETURNING *),
 v AS (INSERT INTO vulnerability(key) VALUES($4) ON CONFLICT (key) DO UPDATE SET version=vulnerability.version+1 RETURNING id),
 l AS (INSERT INTO document_vulnerability SELECT d.id,v.id FROM d,v ON CONFLICT DO NOTHING),
 w AS (INSERT INTO score_revision(revision_id,origin,cvss,vector,base) SELECT id,'x','3.1','x',$5::numeric FROM r WHERE $5::numeric IS NOT NULL)
 UPDATE document SET revision_id=r.id FROM r WHERE document.id=r.document_id`, source, trust, kind, cve, score, published, fetched)
	}
	// Scored a week after the publication, by a source that Pointer follows.
	revise("known", "A", "vulnerability", "CVE-2026-1", nil, "9 days", "5 days")
	revise("known", "A", "vulnerability", "CVE-2026-1", 9.8, "9 days", "1 hour")
	// Critical before, and now revised or repeated by another source.
	revise("known", "A", "vulnerability", "CVE-2026-2", 9.1, "9 days", "5 days")
	revise("known", "A", "vulnerability", "CVE-2026-2", 9.3, "9 days", "1 hour")
	// The first load of a source brings its archive and one fresh advisory.
	revise("new", "B", "vulnerability", "CVE-2026-2", 9.1, "2 hours", "1 hour")
	revise("new", "B", "vulnerability", "CVE-2024-3", 9.9, "700 days", "1 hour")
	revise("new", "B", "vulnerability", "CVE-2026-4", 9.0, "2 hours", "1 hour")
	revise("new", "B", "vulnerability", "CVE-2026-5", 8.9, "2 hours", "1 hour")
	revise("unreviewed", "C", "vulnerability", "CVE-2026-6", 9.9, "2 hours", "1 hour")
	// Now exploited, although critical before.
	revise("known", "A", "vulnerability", "CVE-2026-7", 9.5, "9 days", "5 days")
	revise("catalog", "A", "kev", "CVE-2026-7", nil, "2 hours", "1 hour")
	testdb.Exec(t, c.api.DB, "UPDATE notification_setting SET next_daily=now(),next_weekly=now()+interval '1 day'")
	c.run(Digest)
	id := testapi.Get(c.safety.Do("GET", "notifications?kind=daily", nil, 200), "items.0.id")
	news := func() (keys []string) {
		for _, n := range c.safety.Do("GET", "notifications/"+id, nil, 200)["digest"].(map[string]any)["news"].([]any) {
			keys = append(keys, n.(map[string]any)["key"].(string))
		}
		return keys
	}
	want := []string{"CVE-2026-7", "CVE-2026-1", "CVE-2026-4"}
	if got := news(); !slices.Equal(got, want) {
		t.Errorf("news %v, want %v", got, want)
	}
	revise("known", "A", "vulnerability", "CVE-2026-1", 5.0, "9 days", "-1 hour")
	if got := news(); !slices.Equal(got, want) {
		t.Errorf("a later revision changes the digest to %v", got)
	}
}

func TestLateSource(t *testing.T) {
	c := start(t)
	testdb.Exec(t, c.api.DB, "UPDATE source SET enabled=true,active_since=now()-interval '3 days',last_success=now()-interval '2 days' WHERE name='CISA KEV'")
	c.run(Watch, Watch)
	c.wants(sent, "source system 0 root")
	view := c.api.Root.Do("GET", "notifications", nil, 200)
	if got := testapi.Get(view, "items.0.source.name"); got != "CISA KEV" {
		t.Errorf("late source %s", got)
	}
	testdb.Exec(t, c.api.DB, "UPDATE source SET last_success=now()-interval '1 day' WHERE name='CISA KEV'")
	c.run(Watch)
	c.wants(sent, "source system 0 root, source system 0 root")
}

// What became due before a restoration may have been sent by the former
// service, even if the copy had not planned it yet.
func TestDueBeforeRestoration(t *testing.T) {
	c := start(t)
	c.channels()
	testdb.Exec(t, c.api.DB, "UPDATE audience SET slack_channel='C1' WHERE kind='security'")
	pay := c.service("付款", c.pay)
	c.alert(pay, "CVE-2026-1", "immediate")
	testdb.Exec(t, c.api.DB, "UPDATE notice SET created_at=now()-interval '2 hours'")
	testdb.Exec(t, c.api.DB, "INSERT INTO recovery(data_at) VALUES(now()-interval '3 hours')")
	c.run(Announce)
	c.wants("SELECT string_agg(DISTINCT state||' '||error||' '||(next_at IS NULL),',') FROM delivery", "held restored true")
	c.alert(pay, "CVE-2026-2", "immediate")
	testdb.Exec(t, c.api.DB, "UPDATE notice SET created_at=now()-interval '10 minutes' WHERE handled_at IS NULL")
	testdb.Exec(t, c.api.DB, "UPDATE recovery SET stopped_at=now()-interval '1 hour'")
	c.run(Announce)
	c.wants("SELECT string_agg(DISTINCT state,',' ORDER BY state) FROM delivery", "held,pending")
}

func TestLateBackup(t *testing.T) {
	c := start(t)
	count := "SELECT count(*)::text FROM notification WHERE kind='backup'"
	testdb.Exec(t, c.api.DB, "INSERT INTO backup_run(file,state,started_at,finished_at,size,digest) VALUES('a','succeeded',now()-interval '25 hours',now(),1,'x')")
	c.run(Backup)
	c.wants(count, "0")
	testdb.Exec(t, c.api.DB, "UPDATE backup_run SET started_at=now()-interval '27 hours'")
	testdb.Exec(t, c.api.DB, "INSERT INTO backup_run(file,state,finished_at) VALUES('b','failed',now())")
	c.run(Backup, Backup)
	c.wants(count, "1")
	c.wants("SELECT string_agg(p.name,',') FROM notification n JOIN notification_recipient r ON r.notification_id=n.id JOIN account p ON p.id=r.account_id WHERE n.kind='backup'", "root")
}
