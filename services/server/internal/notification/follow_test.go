package notification

import (
	"fmt"
	"mime"
	"net/mail"
	"strings"
	"testing"

	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

func (c *company) follow() {
	c.Helper()
	for {
		due, err := Follow(c.Context(), c.api.DB)
		if err != nil {
			c.Fatal(err)
		}
		if !due {
			return
		}
	}
}

// watchlist stores a list the way its own module does.
func (c *company) watchlist(name string, account, team any, severity any, kind, value string) int64 {
	c.Helper()
	return testapi.Value[int64](c.api, `WITH w AS (INSERT INTO watchlist(name,account_id,team_id,severity,created_by) SELECT $1,(SELECT id FROM account WHERE name=$2),$3,$4,min(id) FROM account RETURNING id)
 INSERT INTO watch_term(watchlist_id,kind,value,query) SELECT id,$5,$6,CASE WHEN $5='keyword' THEN phraseto_tsquery('english',$6) END FROM w RETURNING watchlist_id`, name, account, team, severity, kind, value)
}

const told = `SELECT string_agg(concat_ws(' ',w.name,(SELECT string_agg(coalesce(v.key,d.external_id),'+' ORDER BY i.id) FROM notification_item i LEFT JOIN vulnerability v ON v.id=i.vulnerability_id LEFT JOIN document d ON d.id=i.document_id WHERE i.notification_id=n.id),
 'to',(SELECT string_agg(p.name||CASE WHEN r.popup THEN '!' ELSE '' END,'+' ORDER BY p.name) FROM notification_recipient r JOIN account p ON p.id=r.account_id WHERE r.notification_id=n.id)),', ' ORDER BY n.id)
 FROM notification n LEFT JOIN watchlist w ON w.id=n.watchlist_id WHERE n.kind IN ('watch','warning')`

// One person follows a product and a team one number. The company has no
// inventory at all.
func TestFollow(t *testing.T) {
	c := start(t)
	c.channels()
	c.api.Publish(testapi.Document{Source: "nvd", ID: "CVE-2025-1", Title: "Older flaw in Spring Boot", Score: 9.8})
	boot := c.watchlist("Boot", "developer", nil, nil, "keyword", "spring boot")
	c.watchlist("Number", nil, c.ship, nil, "vulnerability", "CVE-2026-2")
	soon := func() {
		testdb.Exec(t, c.api.DB, "UPDATE watchlist SET next_check=now()")
		c.follow()
	}
	soon()
	c.wants(told, "") // What was known before the list is no news.
	c.api.Publish(testapi.Document{Source: "nvd", ID: "CVE-2026-1", Title: "Flaw in Spring Boot", Score: 7.5})
	c.api.Publish(testapi.Document{Source: "blog", Trust: "C", Kind: "article", ID: "talk", Title: "Spring Boot in the news"})
	c.api.Publish(testapi.Document{Source: "blog", Trust: "C", Kind: "article", ID: "past", Title: "Spring Boot history", Published: 30 * 24 * 3600e9})
	c.api.Publish(testapi.Document{Source: "nvd", ID: "CVE-2026-2", Title: "Something else"})
	c.follow()
	c.wants(told, "") // Not due yet.
	soon()
	first := "Boot CVE-2026-1+talk to developer, Number CVE-2026-2 to shipping"
	c.wants(told, first)
	c.wants(outside, "") // News stays inside.
	c.wants("SELECT (count(*) FILTER (WHERE next_check>now()+interval '59 minutes'))::text FROM watchlist", "2")
	soon()
	c.wants(told, first)
	// A higher class or known exploitation is news again. A new revision is not.
	c.api.Publish(testapi.Document{Source: "nvd", ID: "CVE-2026-1", Title: "Flaw in Spring Boot", Score: 8.5, Package: "maven/org.example/ledger", Below: "2"})
	soon()
	c.wants(told, first)
	c.api.Publish(testapi.Document{Source: "nvd", ID: "CVE-2026-1", Title: "Flaw in Spring Boot", Score: 9.1})
	soon()
	c.api.Publish(testapi.Document{Source: "kev", Kind: "kev", ID: "CVE-2026-1", Title: "Flaw"})
	soon()
	c.wants(told, first+", Boot CVE-2026-1 to developer, Boot CVE-2026-1 to developer")
	c.wants("SELECT ((SELECT count(*) FROM alert)+(SELECT count(*) FROM notice))::text", "0")

	list := c.developer.Do("GET", "notifications?kind=watch", nil, 200)
	for path, want := range map[string]string{"total": "3", "items.2.watchlist.name": "Boot", "items.2.items": "2", "items.2.alerts": "0", "items.2.vulnerability": "<nil>"} {
		if got := testapi.Get(list, path); got != want {
			t.Errorf("%s is %s, want %s", path, got, want)
		}
	}
	path := "notifications/" + testapi.Get(list, "items.2.id")
	detail := c.developer.Do("GET", path, nil, 200)
	if got := testapi.Get(detail, "news.vulnerabilities.0.key") + testapi.Get(detail, "news.articles.0.title"); got != "CVE-2026-1Spring Boot in the news" {
		t.Errorf("got %s", got)
	}
	c.owner.Do("GET", path, nil, 404)

	// Silence, removal and a disabled account end the news, not the history.
	c.api.Publish(testapi.Document{Source: "nvd", ID: "CVE-2026-3", Title: "Next flaw in Spring Boot"})
	testdb.Exec(t, c.api.DB, "UPDATE watchlist SET notify=false WHERE id=$1", boot)
	soon()
	testdb.Exec(t, c.api.DB, "UPDATE watchlist SET notify=true,deleted_at=now() WHERE id=$1", boot)
	soon()
	testdb.Exec(t, c.api.DB, "UPDATE watchlist SET deleted_at=NULL WHERE id=$1", boot)
	testdb.Exec(t, c.api.DB, "UPDATE account SET enabled=false WHERE name='developer'")
	soon()
	c.wants("SELECT count(*)::text FROM notification", "4")
	testdb.Exec(t, c.api.DB, "UPDATE account SET enabled=true WHERE name='developer'")
	soon()
	c.wants("SELECT count(*)::text FROM notification", "5")
	c.developer.Do("GET", path, nil, 200)
}

func TestWarnings(t *testing.T) {
	c := start(t)
	c.channels()
	c.api.Root.Do("PUT", "notification-policies/security/1", nil, 422)
	testdb.Exec(t, c.api.DB, "UPDATE audience SET mailboxes='{soc@company.example}' WHERE kind='security'")
	c.api.Publish(testapi.Document{Source: "blog", Trust: "C", Kind: "article", ID: "calm", Title: "CVE-2026-1 explained", CVEs: []string{"CVE-2026-1"}})
	c.api.Publish(testapi.Document{Source: "blog", Trust: "C", Kind: "article", ID: "past", Title: "Old zero-day", Published: 10 * 24 * 3600e9})
	c.api.Publish(testapi.Document{Source: "vendor", ID: "CVE-2026-2", Title: "Advisory"})
	c.api.Publish(testapi.Document{Source: "blog", Trust: "C", Kind: "article", ID: "settled", Title: "CVE-2026-2 exploited in attacks", CVEs: []string{"CVE-2026-2"}})
	c.run(Warn)
	c.wants(told, "")
	c.api.Publish(testapi.Document{Source: "blog", Trust: "C", Kind: "article", ID: "alarm", Title: "Hackers exploit unknown flaw"})
	c.run(Warn, Warn)
	c.wants(told, "alarm to safety!")
	c.deliver()
	c.wants(outside, "mail soc@company.example sent")
	letter, _ := mail.ReadMessage(strings.NewReader(c.relay.mails[0]))
	if subject, _ := new(mime.WordDecoder).DecodeHeader(letter.Header.Get("Subject")); subject != "[Pointer] 待確認情資預警" {
		t.Errorf("subject %s", subject)
	}
	// More reports wait for the next hour and then travel together.
	for i := range 2 {
		c.api.Publish(testapi.Document{Source: "blog", Trust: "C", Kind: "article", ID: fmt.Sprint("more", i), Title: "New zero-day", Published: 60e9})
	}
	c.run(Warn)
	c.wants("SELECT count(*)::text FROM notification", "1")
	testdb.Exec(t, c.api.DB, "UPDATE notification SET created_at=created_at-interval '61 minutes'")
	c.run(Warn, Warn)
	c.wants(told, "alarm to safety!, more1+more0 to safety!")
	c.wants("SELECT ((SELECT count(*) FROM alert)+(SELECT count(*) FROM job))::text", "1")
	id := testapi.Get(c.safety.Do("GET", "notifications", nil, 200), "items.1.id")
	if got := testapi.Get(c.safety.Do("GET", "notifications/"+id, nil, 200), "news.articles.0.unconfirmed"); got != "true" {
		t.Errorf("unconfirmed is %s", got)
	}
	c.developer.Do("GET", "notifications/"+id, nil, 404)
}
