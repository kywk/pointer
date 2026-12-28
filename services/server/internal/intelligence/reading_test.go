package intelligence

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

func rss(items ...string) string {
	return `<?xml version="1.0"?><rss version="2.0"><channel><title>x</title>` + strings.Join(items, "") + "</channel></rss>"
}

func report(id, title, body, date string) string {
	return fmt.Sprintf("<item><title>%s</title><link>https://news.example/%s</link><guid>%s</guid><pubDate>%s</pubDate><description>%s</description></item>", title, id, id, date, body)
}

// News comes first, the advisory a day later. Only the advisory confirms.
func TestNewsBeforeAdvisory(t *testing.T) {
	c, s := setup(t)
	testdb.Exec(t, c.db, "DELETE FROM source")
	api := testapi.New(t, c.db, Register)
	pay, ship := api.Root.Create("teams", map[string]any{"name": "付款組"}), api.Root.Create("teams", map[string]any{"name": "物流組"})
	reader, other := api.Member("reader", pay, "viewer"), api.Member("other", ship, "viewer")
	is := func(path, field, expected string) {
		t.Helper()
		if got := testapi.Get(reader.Do("GET", path, nil, 200), field); got != expected {
			t.Errorf("%s in %s is %s, want %s", field, path, got, expected)
		}
	}
	news := c.add(t, "feed", s.url()+"/news")
	testdb.Exec(t, c.db, "UPDATE source SET trust='C' WHERE id=$1", news)
	date := testdb.Value[string](t, c.db, `SELECT to_char(now()-interval '1 hour','Dy, DD Mon YYYY HH24:MI:SS "GMT"')`)
	s.set("/news", rss(report("1", "兩個帳本漏洞", "CVE-2026-0001 與 CVE-2026-0002", date), report("2", "Second look", "CVE-2026-0001 again", "Tue, 01 Dec 2026 00:00:00 GMT"),
		report("3", "帳本軟體出現零時差漏洞", "尚無編號", date), report("4", "Weekly patches", "Nothing special", date)))
	want(t, c.sync(t, news), "succeeded 4/0/0/0")

	is("articles", "total", "4")
	is("articles", "items.3.title", "Second look") // By date, although it was collected with the others.
	is("articles?unconfirmed=1", "total", "3")
	is("articles?q="+url.QueryEscape("帳本"), "total", "2")
	is("vulnerabilities", "total", "2")
	is("vulnerabilities?q=cve-2026-0001", "items.0.confirmed", "false")
	is("vulnerabilities?q=cve-2026-0001", "items.0.articles", "2")
	testdb.Exec(t, c.db, `INSERT INTO vulnerability_alias(alias,vulnerability_id) SELECT 'GHSA-aaaa-bbbb-cccc',id FROM vulnerability WHERE key='CVE-2026-0001'`)
	for _, typed := range []string{"ghsa-AAAA-bbbb-cccc", "GHSA-aaaa-bbbb-cccc"} {
		is("vulnerabilities?q="+typed, "items.0.key", "CVE-2026-0001")
		is("vulnerabilities/"+typed, "key", "CVE-2026-0001")
	}
	is("vulnerabilities/CVE-2026-0001", "description", "<nil>")
	is("vulnerabilities/CVE-2026-0001", "news.1.title", "Second look")
	if n := testdb.Value[int](t, c.db, "SELECT count(*) FROM job WHERE kind='match'"); n != 0 {
		t.Errorf("news queued %d comparisons", n)
	}

	id := c.add(t, "osv", s.url()+"/osv/")
	s.set("/osv/modified_id.csv", "2026-12-20T00:00:00Z,T-1\n")
	s.set("/osv/all.zip", archiveOf(t, osvRecord("T-1", "2026-12-20T00:00:00Z", high, `"CVE-2026-0001"`)))
	want(t, c.sync(t, id), "succeeded 1/0/0/0")
	is("vulnerabilities/T-1", "key", "CVE-2026-0001")
	is("documents?q=CVE-2026-0001&kind=vulnerability", "total", "1")
	is("documents?q=CVE-2026-0001&kind=vulnerability", "items.0.externalId", "T-1")
	is("vulnerabilities/cve-2026-0001", "confirmed", "true")
	is("vulnerabilities/CVE-2026-0001", "title", "帳本遠端漏洞")
	is("vulnerabilities/CVE-2026-0001", "score", "8.8")
	is("vulnerabilities/CVE-2026-0001", "affected.0.fixed.0", "1.5")
	is("vulnerabilities/CVE-2026-0001", "documents.0.origins.0", "https://vendor.example/advisory/1")
	is("articles?unconfirmed=1", "total", "1") // The report about both is settled by one of them.
	is("articles?unconfirmed=1", "items.0.title", "帳本軟體出現零時差漏洞")
	is("vulnerabilities?severity=high", "total", "1")
	is("vulnerabilities?severity=critical", "total", "0")
	is("vulnerabilities?q="+url.QueryEscape("帳本"), "total", "1")
	for typed, total := range map[string]string{"org.example:ledger": "1", "pkg:maven/org.example/ledger": "1", "Ledger": "1", "org.example:unknown": "0"} {
		is("vulnerabilities?q="+url.QueryEscape(typed), "total", total) // Its text never names the package.
	}
	reader.Do("GET", "vulnerabilities?severity=huge", nil, 422)
	reader.Do("GET", "vulnerabilities?watchlist=1", nil, 404)
	reader.Do("GET", "vulnerabilities/CVE-2026-9999", nil, 404)

	// Every reader gets the same public answer.
	mine, _ := json.Marshal(reader.Do("GET", "vulnerabilities/CVE-2026-0001", nil, 200))
	theirs, _ := json.Marshal(other.Do("GET", "vulnerabilities/CVE-2026-0001", nil, 200))
	if string(mine) != string(theirs) {
		t.Error("two readers get different public data")
	}

	// A higher score is news, with the older one still on record.
	since := func(column string) string {
		return testdb.Value[string](t, c.db, "SELECT coalesce((now()-"+column+"<interval '1 minute')::text,'never') FROM vulnerability WHERE key='CVE-2026-0001'")
	}
	testdb.Exec(t, c.db, "UPDATE vulnerability SET noted_at=noted_at-interval '1 day'")
	want(t, since("major_at"), "never")
	s.set("/osv/modified_id.csv", "2026-12-21T00:00:00Z,T-1\n2026-12-20T00:00:00Z,T-1\n")
	s.set("/osv/T-1.json", osvRecord("T-1", "2026-12-21T00:00:00Z", critical, `"CVE-2026-0001"`))
	want(t, c.sync(t, id), "succeeded 0/1/0/0")
	want(t, since("noted_at")+" "+since("major_at"), "true true")
	is("vulnerabilities/CVE-2026-0001", "history.0.score", "9.8")
	is("vulnerabilities/CVE-2026-0001", "history.1.score", "8.8")
	// Another revision with the same class is not.
	testdb.Exec(t, c.db, "UPDATE vulnerability SET noted_at=noted_at-interval '1 day'")
	s.set("/osv/modified_id.csv", "2026-12-22T00:00:00Z,T-1\n2026-12-21T00:00:00Z,T-1\n")
	s.set("/osv/T-1.json", osvRecord("T-1", "2026-12-22T00:00:00Z", critical, `"CVE-2026-0001"`))
	want(t, c.sync(t, id), "succeeded 0/1/0/0")
	want(t, since("noted_at"), "false")
}

func TestSummaries(t *testing.T) {
	c, _ := setup(t)
	api := testapi.New(t, c.db, Register)
	state := func(key string) string {
		t.Helper()
		return testdb.Value[string](t, c.db, `SELECT concat_ws(' ',score,CASE WHEN kev THEN 'kev' END,CASE WHEN confirmed THEN 'confirmed' END,CASE WHEN withdrawn THEN 'withdrawn' END,
 'noted',(extract(epoch FROM now()-noted_at)/86400)::int,'major',(extract(epoch FROM now()-major_at)/86400)::int) FROM vulnerability WHERE key=$1`, key)
	}
	// The archive of a new source keeps its own dates, except for today's news.
	api.Publish(testapi.Document{Source: "nvd", ID: "CVE-2020-1", Title: "CVE-2020-1 old", Score: 9.8, Published: 400 * 24 * 3600e9, Archive: true})
	want(t, state("CVE-2020-1"), "9.8 confirmed noted 400 major 400")
	api.Publish(testapi.Document{Source: "nvd", ID: "CVE-2026-2", Title: "CVE-2026-2 fresh", Score: 9.8, Published: 2 * 3600e9, Archive: true})
	want(t, state("CVE-2026-2"), "9.8 confirmed noted 0 major 0")
	// Known exploitation counts from the day of the listing.
	api.Publish(testapi.Document{Source: "kev", Kind: "kev", ID: "CVE-2020-1", Title: "Old Product Flaw", Published: 30 * 24 * 3600e9, Archive: true})
	want(t, state("CVE-2020-1"), "9.8 kev confirmed noted 30 major 30")
	want(t, testdb.Value[string](t, c.db, "SELECT title FROM vulnerability WHERE key='CVE-2020-1'"), "Old Product Flaw")
	// A source without review neither scores nor confirms.
	api.Publish(testapi.Document{Source: "blog", Trust: "C", ID: "CVE-2026-3", Title: "Claim", Score: 10})
	want(t, state("CVE-2026-3"), "noted 0 major")
	// A further affected product is news, a repeated one is not.
	api.Publish(testapi.Document{Source: "nvd", ID: "CVE-2026-4", Title: "Ledger", Score: 5, Package: "maven/org.example/ledger", Below: "2"})
	testdb.Exec(t, c.db, "UPDATE vulnerability SET noted_at=noted_at-interval '3 days'")
	api.Publish(testapi.Document{Source: "nvd", ID: "CVE-2026-4", Title: "Ledger", Score: 5, Package: "maven/org.example/ledger", Below: "3"})
	want(t, state("CVE-2026-4"), "5.0 confirmed noted 3 major")
	api.Publish(testapi.Document{Source: "osv", ID: "CVE-2026-4", Title: "Ledger", Package: "npm/ledger", Below: "3"})
	want(t, state("CVE-2026-4"), "5.0 confirmed noted 0 major")

	// Equal times page completely and only once.
	testdb.Exec(t, c.db, "UPDATE vulnerability SET noted_at=date_trunc('day',now())")
	seen, path := map[string]bool{}, "vulnerabilities?limit=1"
	for cursor := ""; ; {
		page := api.Root.Do("GET", path+cursor, nil, 200)
		want(t, testapi.Get(page, "total"), "4")
		seen[testapi.Get(page, "items.0.key")] = true
		if page["nextCursor"] == nil {
			break
		}
		if cursor = "&cursor=" + page["nextCursor"].(string); len(seen) > 4 {
			t.Fatal("paging does not end")
		}
	}
	if len(seen) != 4 {
		t.Errorf("saw %v", seen)
	}
	api.Root.Do("GET", path+"&cursor=x", nil, 422)

	// major=true selects non-withdrawn major vulnerabilities (matching funnel.publicMajor).
	want(t, testapi.Get(api.Root.Do("GET", "vulnerabilities?major=true", nil, 200), "total"), "2")
	testdb.Exec(t, c.db, "UPDATE vulnerability SET withdrawn=true WHERE key='CVE-2026-2'")
	want(t, testapi.Get(api.Root.Do("GET", "vulnerabilities?major=true", nil, 200), "total"), "1")
	want(t, testapi.Get(api.Root.Do("GET", "vulnerabilities?major=true", nil, 200), "items.0.key"), "CVE-2020-1")
	api.Root.Do("GET", "vulnerabilities?major=false", nil, 422)
}

func TestDocumentsSearchIncludesAliasesAndUpstream(t *testing.T) {
	c, s := setup(t)
	testdb.Exec(t, c.db, "DELETE FROM source")
	api := testapi.New(t, c.db, Register)
	pay := api.Root.Create("teams", map[string]any{"name": "付款組"})
	reader := api.Member("reader", pay, "viewer")

	id := c.add(t, "osv", s.url()+"/osv/")
	s.set("/osv/modified_id.csv", "2026-12-20T00:00:00Z,DEMO-1\n")
	s.set("/osv/all.zip", archiveOf(t, `{
 "id":"DEMO-1",
 "modified":"2026-12-20T00:00:00Z",
 "published":"2026-12-01T00:00:00Z",
 "summary":"帳本遠端漏洞",
 "aliases":["CVE-2026-90001"],
 "upstream":["CVE-2026-90002"],
 "severity":[{"type":"CVSS_V3","score":"`+high+`"}],
 "affected":[{"package":{"ecosystem":"Maven","name":"org.example:ledger"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.5"}]}]}]
}`))
	want(t, c.sync(t, id), "succeeded 1/0/0/0")

	for _, q := range []string{"CVE-2026-90001", "cve-2026-90001", "CVE-2026-90002"} {
		res := reader.Do("GET", "documents?q="+url.QueryEscape(q), nil, 200)
		if got := testapi.Get(res, "total"); got != "1" {
			t.Fatalf("documents?q=%s total=%s, want 1", q, got)
		}
		if got := testapi.Get(res, "items.0.externalId"); got != "DEMO-1" {
			t.Fatalf("documents?q=%s externalId=%s, want DEMO-1", q, got)
		}
	}
	if got := testapi.Get(reader.Do("GET", "documents?q=CVE-2026-99999", nil, 200), "total"); got != "0" {
		t.Fatalf("documents?q=CVE-2026-99999 total=%s, want 0", got)
	}
}
