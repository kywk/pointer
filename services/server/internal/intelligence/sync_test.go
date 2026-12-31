package intelligence

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"pointer/server/internal/platform"
	"pointer/server/internal/testdb"
)

// site is a local HTTPS source whose files a test can replace between runs.
type site struct {
	*httptest.Server
	mu    sync.Mutex
	files map[string]string
	asked []string
}

func (s *site) set(path, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[path] = body
}

func (s *site) url() string { return strings.Replace(s.URL, "127.0.0.1", "localhost", 1) }

func setup(t *testing.T) (*Collector, *site) {
	return setupSite(t, testdb.New(t))
}

func setupSite(t *testing.T, db *pgxpool.Pool) (*Collector, *site) {
	s := &site{files: map[string]string{}}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.asked = append(s.asked, r.URL.RequestURI())
		body, ok := s.files[r.URL.RequestURI()]
		if !ok {
			body, ok = s.files[r.URL.Path]
		}
		if part, stall := strings.CutPrefix(body, "stall "); stall {
			w.Write([]byte(part))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		} else if target, redirect := strings.CutPrefix(body, "redirect "); redirect {
			http.Redirect(w, r, target, http.StatusFound)
		} else if !ok {
			http.NotFound(w, r)
		} else {
			w.Write([]byte(body))
		}
	}))
	t.Cleanup(s.Close)
	t.Setenv("SOURCE_INTERNAL_HOSTS", "localhost")
	c, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	c.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool, ServerName: "example.com"}
	return c, s
}

func (c *Collector) add(t *testing.T, kind, url string) int64 {
	t.Helper()
	return testdb.Value[int64](t, c.db, `INSERT INTO source(name,kind,url,trust,interval_minutes,enabled,active_since)
 VALUES($1,$2,$3,'B',60,true,now()) RETURNING id`, kind+url, kind, url)
}

// sync runs the source once and returns "state added/revised/unchanged/rejected code".
func (c *Collector) sync(t *testing.T, id int64) string {
	t.Helper()
	testdb.Exec(t, c.db, "INSERT INTO job(kind,source_id) VALUES('source.sync',$1)", id)
	if n := platform.Drain(context.Background(), c.db, platform.Lane{"source.sync": c.Sync}); n != 1 {
		t.Fatalf("ran %d jobs", n)
	}
	return testdb.Value[string](t, c.db, `SELECT concat_ws(' ',state,added||'/'||revised||'/'||unchanged||'/'||rejected,error_code)
 FROM fetch_run WHERE source_id=$1 ORDER BY id DESC LIMIT 1`, id)
}

func want(t *testing.T, got, expected string) {
	t.Helper()
	if got != expected {
		t.Fatalf("got %q, want %q", got, expected)
	}
}

func osvRecord(id, modified, vector, aliases string) string {
	return fmt.Sprintf(`{"id":%q,"modified":%q,"published":"2026-12-01T00:00:00Z","summary":"帳本遠端漏洞","aliases":[%s],
 "severity":[{"type":"CVSS_V3","score":%q}],"references":[{"type":"ADVISORY","url":"https://vendor.example/advisory/1"}],
 "affected":[{"package":{"ecosystem":"Maven","name":"org.example:ledger"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.5"}]}]}]}`,
		id, modified, aliases, vector)
}

func archiveOf(t *testing.T, files ...string) string {
	t.Helper()
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	for i, body := range files {
		w, err := z.Create(fmt.Sprintf("%d.json", i))
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	z.Close()
	return out.String()
}

const (
	high     = "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" // 8.8
	critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" // 9.8
)

func TestOSVRevisionsAndRetry(t *testing.T) {
	c, s := setup(t)
	id := c.add(t, "osv", s.url()+"/osv/")
	s.set("/osv/modified_id.csv", "2026-12-20T00:00:00Z,T-1\n")
	s.set("/osv/all.zip", archiveOf(t, osvRecord("T-1", "2026-12-20T00:00:00Z", high, `"CVE-2026-0001"`)))
	want(t, c.sync(t, id), "succeeded 1/0/0/0")
	want(t, c.sync(t, id), "succeeded 0/0/0/0")

	// The revision keeps the old score, and repeating it changes nothing.
	s.set("/osv/modified_id.csv", "2026-12-21T00:00:00Z,T-1\n2026-12-20T00:00:00Z,T-1\n")
	s.set("/osv/T-1.json", osvRecord("T-1", "2026-12-21T00:00:00Z", critical, `"CVE-2026-0001"`))
	want(t, c.sync(t, id), "succeeded 0/1/0/0")
	want(t, testdb.Value[string](t, c.db, "SELECT string_agg(base::text,' ' ORDER BY s.id) FROM score_revision s"), "8.8 9.8")
	testdb.Exec(t, c.db, `UPDATE source SET position='{"through":"2026-12-20T00:00:00Z"}'`)
	want(t, c.sync(t, id), "succeeded 0/0/1/0")
	want(t, testdb.Value[string](t, c.db, "SELECT count(*)::text FROM document_revision"), "2")

	// An older copy cannot replace the current revision.
	testdb.Exec(t, c.db, `UPDATE source SET position='{"through":"2026-12-20T00:00:00Z"}'`)
	s.set("/osv/T-1.json", osvRecord("T-1", "2026-12-19T00:00:00Z", high, ""))
	want(t, c.sync(t, id), "succeeded 0/0/1/0")

	// One damaged record is reported and retried without losing the others.
	s.set("/osv/modified_id.csv", "2026-12-22T00:00:00Z,T-3\n2026-12-22T00:00:00Z,T-2\n")
	s.set("/osv/T-2.json", osvRecord("T-2", "2026-12-22T00:00:00Z", high, ""))
	s.set("/osv/T-3.json", "{broken")
	success := testdb.Value[time.Time](t, c.db, "SELECT last_success FROM source WHERE id=$1", id)
	want(t, c.sync(t, id), "partial 1/0/0/1")
	want(t, c.sync(t, id), "partial 0/0/0/1")
	if again := testdb.Value[time.Time](t, c.db, "SELECT last_success FROM source WHERE id=$1", id); !again.Equal(success) {
		t.Error("a partial run must not count as success")
	}
	s.set("/osv/T-3.json", osvRecord("T-3", "2026-12-22T00:00:00Z", high, ""))
	want(t, c.sync(t, id), "succeeded 1/0/0/0")

	// An outage keeps the data and the success time, and counts failures.
	s.set("/osv/modified_id.csv", "redirect https://elsewhere.example/")
	want(t, c.sync(t, id), "failed 0/0/0/0 unapproved_redirect")
	want(t, c.sync(t, id), "failed 0/0/0/0 unapproved_redirect")
	want(t, testdb.Value[string](t, c.db, "SELECT failures||' '||(last_success<last_attempt)||' '||(SELECT count(*) FROM document) FROM source WHERE id=$1", id), "2 true 3")
	want(t, testdb.Value[string](t, c.db, "SELECT count(*)::text FROM job WHERE kind='match'"), "4")
}

func TestPrivateDestinationIsRefused(t *testing.T) {
	c, s := setup(t)
	t.Setenv("SOURCE_INTERNAL_HOSTS", "")
	out, err := platform.NewOutbound()
	if err != nil {
		t.Fatal(err)
	}
	c.fetcher = newFetcher(out)
	id := c.add(t, "feed", s.url()+"/feed")
	want(t, c.sync(t, id), "failed 0/0/0/0 blocked_destination")
	if len(s.asked) != 0 {
		t.Error("the private host received a request")
	}
}

func TestKEVIsACompleteCatalog(t *testing.T) {
	c, s := setup(t)
	id := c.add(t, "kev", s.url()+"/kev.json")
	catalog := func(ids ...string) {
		items := make([]string, len(ids))
		for i, cve := range ids {
			items[i] = fmt.Sprintf(`{"cveID":%q,"vulnerabilityName":"n","dateAdded":"2026-12-01"}`, cve)
		}
		s.set("/kev.json", fmt.Sprintf(`{"dateReleased":"2026-12-20T00:00:00Z","count":%d,"vulnerabilities":[%s]}`, len(ids), strings.Join(items, ",")))
	}
	catalog("CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004")
	want(t, c.sync(t, id), "succeeded 4/0/0/0")
	catalog("CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003")
	want(t, c.sync(t, id), "succeeded 0/1/3/0")
	want(t, testdb.Value[string](t, c.db, `SELECT string_agg(external_id,' ') FROM document d JOIN document_revision r ON r.id=d.revision_id WHERE withdrawn`), "CVE-2026-0004")
	catalog("CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004")
	want(t, c.sync(t, id), "succeeded 0/1/3/0")
	catalog("CVE-2026-0001")
	want(t, c.sync(t, id), "failed 0/0/0/0 unexpected_shrink")
	s.set("/kev.json", `{"dateReleased":"2026-12-20T00:00:00Z","count":9,"vulnerabilities":[]}`)
	want(t, c.sync(t, id), "failed 0/0/0/0 invalid_format")
	want(t, testdb.Value[string](t, c.db, `SELECT count(*)::text FROM document d JOIN document_revision r ON r.id=d.revision_id WHERE NOT withdrawn`), "4")
}

func TestNewsRelatesWithoutEvidence(t *testing.T) {
	c, s := setup(t)
	id := c.add(t, "feed", s.url()+"/rss")
	s.set("/rss", `<?xml version="1.0"?><rss version="2.0"><channel><title>x</title>
 <item><title>兩個漏洞 CVE-2026-0001</title><link>https://news.example/1</link><guid>1</guid><pubDate>Tue, 1 Dec 2026 00:00:00 GMT</pubDate>
  <description><![CDATA[<p>另見 cve-2026-0002</p><script>fetch('/api/v1/me')</script>]]></description></item>
 <item><title>javascript</title><link>javascript:alert(1)</link></item></channel></rss>`)
	want(t, c.sync(t, id), "partial 1/0/0/1")
	// The rejected entry stays visible, but the feed was read.
	want(t, testdb.Value[string](t, c.db, "SELECT (last_success IS NOT NULL)::text FROM source WHERE id=$1", id), "true")
	want(t, testdb.Value[string](t, c.db, "SELECT body||' '||kind FROM document_revision r JOIN document d ON d.revision_id=r.id"), "另見 cve-2026-0002 article")
	want(t, testdb.Value[string](t, c.db, "SELECT string_agg(key,' ' ORDER BY key) FROM document_vulnerability JOIN vulnerability v ON v.id=vulnerability_id"), "CVE-2026-0001 CVE-2026-0002")
	want(t, testdb.Value[string](t, c.db, "SELECT count(*)::text FROM job WHERE kind='match'"), "0")
	s.set("/rss", `<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Atom</title><id>a</id>
 <link rel="alternate" href="https://news.example/a"/><updated>2026-12-02T00:00:00Z</updated><content type="html">&lt;b&gt;text&lt;/b&gt;</content></entry></feed>`)
	want(t, c.sync(t, id), "succeeded 1/0/0/0")
}

func TestCVEListFollowsTheChangeLog(t *testing.T) {
	c, s := setup(t)
	id := c.add(t, "cve", s.url()+"/cves/deltaLog.json")
	entry := func(at time.Time, ids ...string) string {
		items := make([]string, len(ids))
		for i, cve := range ids {
			items[i] = fmt.Sprintf(`{"cveId":%q,"githubLink":"https://elsewhere.example/ignored"}`, cve)
		}
		return fmt.Sprintf(`{"fetchTime":%q,"new":[%s],"updated":[]}`, at.UTC().Format(time.RFC3339), strings.Join(items, ","))
	}
	cve := func(id string) string {
		return fmt.Sprintf(`{"cveMetadata":{"cveId":%q,"state":"PUBLISHED","dateUpdated":"2026-12-20T00:00:00Z"},"containers":{"cna":{"title":"t"}}}`, id)
	}
	now := time.Now()
	s.set("/cves/deltaLog.json", "["+entry(now.Add(-time.Hour), "CVE-2026-12345")+","+entry(now.Add(-30*24*time.Hour), "CVE-2026-0009")+"]")
	s.set("/cves/2026/12xxx/CVE-2026-12345.json", cve("CVE-2026-12345"))
	want(t, c.sync(t, id), "succeeded 1/0/0/0")
	s.set("/cves/deltaLog.json", "["+entry(now, "CVE-2026-0001")+","+entry(now.Add(-time.Hour), "CVE-2026-12345")+"]")
	s.set("/cves/2026/0xxx/CVE-2026-0001.json", cve("CVE-2026-0001"))
	s.asked = nil
	want(t, c.sync(t, id), "succeeded 1/0/0/0")
	want(t, strings.Join(s.asked, " "), "/cves/deltaLog.json /cves/2026/0xxx/CVE-2026-0001.json")
}

func TestStalledSourceTimesOut(t *testing.T) {
	c, s := setup(t)
	old := fetchIdle
	fetchIdle = 200 * time.Millisecond
	t.Cleanup(func() { fetchIdle = old })
	for _, tc := range []struct{ kind, path, part string }{
		{"kev", "/kev", `{"count":`},
		{"cve", "/cve", `[{"fetchTime":"2026-12-20T00:00:00Z",`},
		{"osv", "/osv/modified_id.csv", "2026-12-20T00:00:00Z,T-1\n2026-1"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			id := c.add(t, tc.kind, s.url()+"/"+tc.kind)
			testdb.Exec(t, c.db, `UPDATE source SET position='{"through":"2026-12-19T00:00:00Z"}' WHERE id=$1`, id)
			s.set(tc.path, "stall "+tc.part)
			began := time.Now()
			want(t, c.sync(t, id), "failed 0/0/0/0 timeout")
			if spent := time.Since(began); spent > 5*time.Second {
				t.Errorf("%s took %s", tc.kind, spent)
			}
		})
	}
}

func TestDownloadTimeBounds(t *testing.T) {
	if small, large := fetchTime(recordLimit), fetchTime(archiveLimit); small > 5*time.Minute || large > 3*time.Hour {
		t.Errorf("downloads may take %s and %s", small, large)
	}
}

func TestLostChangeLogHistoryIsNoSuccess(t *testing.T) {
	c, s := setup(t)
	id := c.add(t, "cve", s.url()+"/cves/deltaLog.json")
	log := func(at, cve string) {
		s.set("/cves/deltaLog.json", fmt.Sprintf(`[{"fetchTime":%q,"new":[{"cveId":%q}],"updated":[]}]`, at, cve))
		s.set("/cves/2026/0xxx/"+cve+".json", fmt.Sprintf(`{"cveMetadata":{"cveId":%q,"state":"PUBLISHED","dateUpdated":%q},"containers":{"cna":{"title":"t"}}}`, cve, at))
	}
	state := func() string {
		return testdb.Value[string](t, c.db, `SELECT concat_ws(' ',(last_success IS NOT NULL)::text,position#>>'{gap,from}',position#>>'{gap,to}',to_char(covered_to AT TIME ZONE 'UTC','DD')) FROM source WHERE id=$1`, id)
	}
	testdb.Exec(t, c.db, `UPDATE source SET position='{"through":"2026-12-01T00:00:00Z"}',covered_to='2026-12-01T00:00:00Z' WHERE id=$1`, id)
	log("2026-12-10T00:00:00Z", "CVE-2026-0001")
	want(t, c.sync(t, id), "partial 1/0/0/0 history_gap")
	want(t, state(), "false 2026-12-01T00:00:00Z 2026-12-10T00:00:00Z 01")
	// The gap stays although the log reaches back to the last run again.
	want(t, c.sync(t, id), "partial 0/0/0/0 history_gap")
	log("2026-12-20T00:00:00Z", "CVE-2026-0002")
	want(t, c.sync(t, id), "partial 1/0/0/0 history_gap")
	want(t, state(), "false 2026-12-01T00:00:00Z 2026-12-20T00:00:00Z 01")
}

func TestDamagedArchiveEntryIsRetried(t *testing.T) {
	c, s := setup(t)
	id := c.add(t, "osv", s.url()+"/osv/")
	s.set("/osv/modified_id.csv", "2026-12-20T00:00:00Z,0\n")
	s.set("/osv/all.zip", archiveOf(t, osvRecord("0", "2026-12-20T00:00:00Z", high, ""), "{broken", osvRecord("2", "2026-12-20T00:00:00Z", high, "")))
	want(t, c.sync(t, id), "partial 2/0/0/1")
	want(t, testdb.Value[string](t, c.db, "SELECT rejected_ids[1] FROM fetch_run"), "1")
	s.set("/osv/1.json", osvRecord("1", "2026-12-20T00:00:00Z", high, ""))
	want(t, c.sync(t, id), "succeeded 1/0/0/0")
	want(t, testdb.Value[string](t, c.db, "SELECT coalesce(position->>'retry','none') FROM source WHERE id=$1", id), "none")
}

func TestDamagedNVDRecordIsRetried(t *testing.T) {
	c, s := setup(t)
	nvdPause = 0
	id := c.add(t, "nvd", s.url()+"/nvd")
	good := func(cve string) string {
		return fmt.Sprintf(`{"cve":{"id":%q,"published":"2026-01-01T00:00:00.000","lastModified":"2026-12-20T00:00:00.000"}}`, cve)
	}
	page := func(items ...string) string {
		return fmt.Sprintf(`{"startIndex":0,"totalResults":%d,"vulnerabilities":[%s]}`, len(items), strings.Join(items, ","))
	}
	const damaged = `{"cve":{"id":"CVE-2026-0003","published":7}}`
	s.set("/nvd", page(`{"cve":{"id":7}}`, good("CVE-2026-0001"), damaged))
	want(t, c.sync(t, id), "partial 1/0/0/2")
	want(t, testdb.Value[string](t, c.db, "SELECT array_to_string(rejected_ids,',') FROM fetch_run"), "index 0,CVE-2026-0003")

	// Repair the unnamed entry without losing the separate CVE retry.
	s.set("/nvd", page(good("CVE-2026-0002"), good("CVE-2026-0001"), damaged))
	want(t, c.sync(t, id), "partial 1/0/1/1")

	// The second try still fails, the third one finds the repaired record.
	s.set("/nvd", page())
	s.set("/nvd?cveId=CVE-2026-0003", page(damaged))
	want(t, c.sync(t, id), "partial 0/0/0/1")
	want(t, testdb.Value[string](t, c.db, "SELECT position#>>'{retry,CVE-2026-0003}' FROM source WHERE id=$1", id), "2")
	s.set("/nvd?cveId=CVE-2026-0003", page(good("CVE-2026-0003")))
	want(t, c.sync(t, id), "succeeded 1/0/0/0")
}

type nvdSink struct {
	sink
	ids map[string]bool
}

func (s nvdSink) save(_ context.Context, _ *run, records []record, _ position) (tally, error) {
	for _, each := range records {
		s.ids[each.ID] = true
	}
	return tally{}, nil
}

func TestNVDUnnamedPageRetry(t *testing.T) {
	c, site := setupSite(t, nil)
	store := nvdSink{ids: map[string]bool{}}
	at := position{Through: time.Now().UTC().Add(-time.Hour), Index: 12}
	read := func(body string, rejected string) {
		t.Helper()
		site.set("/nvd", body)
		r := run{Collector: c, sink: store, source: source{URL: site.url() + "/nvd", Position: at}}
		if err := r.nvd(t.Context()); err != nil {
			t.Fatal(err)
		}
		want(t, strings.Join(r.rejected, ","), rejected)
		at = r.source.Position
	}
	const broken = `{"startIndex":12,"totalResults":15,"vulnerabilities":[7,{"cve":{"id":"CVE-2026-0001"}},{"cve":{"id":8}}]}`
	read(broken, "index 12,index 14")
	if !store.ids["CVE-2026-0001"] || at.Index != 12 || at.NVDPage == nil {
		t.Fatalf("lost valid sibling or page position: %+v", at)
	}
	end := at.Started
	read(`{"startIndex":12,"totalResults":13,"vulnerabilities":[{"cve":{"id":"CVE-2026-0002"}}]}`, "index 14")
	read(`{"startIndex":12,"totalResults":15,"vulnerabilities":[{"cve":{"id":"CVE-2026-0002"}},{"cve":{"id":"CVE-2026-0001"}},{"cve":{"id":"CVE-2026-0003"}}]}`, "")
	if len(store.ids) != 3 || at.NVDPage != nil || at.Gap != nil || !at.Through.Equal(end) || site.asked[0] != site.asked[1] || site.asked[1] != site.asked[2] {
		t.Fatalf("page recovery: %+v, requests %v", at, site.asked)
	}

	at = position{Index: 12}
	for range retryLimit {
		read(broken, "index 12,index 14")
	}
	read(`{"startIndex":0,"totalResults":0,"vulnerabilities":[]}`, "")
	if at.NVDPage != nil || at.Through.IsZero() || at.Gap == nil || !(&run{to: at.Through}).reached(at).IsZero() {
		t.Fatalf("exhausted page must leave a gap and allow progress: %+v", at)
	}
}

func TestReparseCorrectsStoredRecords(t *testing.T) {
	c, s := setup(t)
	id := c.add(t, "osv", s.url()+"/osv/")
	var files []string
	for i := range batchSize + 5 {
		files = append(files, osvRecord(fmt.Sprintf("T-%d", i), "2026-12-20T00:00:00Z", high, ""))
	}
	s.set("/osv/modified_id.csv", "2026-12-20T00:00:00Z,T-1\n")
	s.set("/osv/all.zip", archiveOf(t, files...))
	c.sync(t, id)
	const facts = "SELECT md5(string_agg(d.external_id||a.otherwise||a.spans::text,',' ORDER BY d.id)) FROM document d LEFT JOIN affected_package a USING(revision_id)"
	right := testdb.Value[string](t, c.db, facts)
	news := testdb.Value[string](t, c.db, "SELECT md5(string_agg(noted_at::text||updated_at::text,',' ORDER BY id)) FROM vulnerability")
	// An older version left other rows for one record of each batch, or none.
	testdb.Exec(t, c.db, `UPDATE affected_package SET otherwise='unknown' WHERE revision_id=(SELECT revision_id FROM document WHERE external_id='T-0')`)
	testdb.Exec(t, c.db, `DELETE FROM affected_package WHERE revision_id=(SELECT revision_id FROM document WHERE external_id='T-204')`)
	testdb.Exec(t, c.db, "DELETE FROM job WHERE kind='match'")

	run := func(want string) {
		t.Helper()
		testdb.Exec(t, c.db, "INSERT INTO job(kind,source_id) VALUES('source.reparse',$1)", id)
		platform.Drain(context.Background(), c.db, platform.Lane{"source.reparse": Reparse})
		got := testdb.Value[string](t, c.db, "SELECT concat_ws(' ',state,result->>'checked',result->>'changed') FROM job WHERE kind='source.reparse' ORDER BY id DESC LIMIT 1")
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	// A run that stopped after the first batch continues behind it.
	testdb.Exec(t, c.db, "UPDATE source SET reparse_after=(SELECT id FROM document ORDER BY id OFFSET 199 LIMIT 1)")
	run("succeeded 5 1")
	testdb.Exec(t, c.db, "UPDATE source SET reparse_after=0")
	run("succeeded 205 1")
	want(t, testdb.Value[string](t, c.db, facts), right)
	testdb.Exec(t, c.db, "UPDATE source SET reparse_after=0")
	run("succeeded 205 0")
	run("succeeded 0 0")
	want(t, testdb.Value[string](t, c.db, facts), right)
	want(t, testdb.Value[string](t, c.db, "SELECT count(*)::text FROM job WHERE kind='match'"), "2")
	want(t, testdb.Value[string](t, c.db, "SELECT count(*)::text FROM document_revision"), "205")
	want(t, testdb.Value[string](t, c.db, "SELECT md5(string_agg(noted_at::text||updated_at::text,',' ORDER BY id)) FROM vulnerability"), news)
}

func TestNVDPagesThenModifications(t *testing.T) {
	c, s := setup(t)
	nvdPause = 0
	id := c.add(t, "nvd", s.url()+"/nvd")
	page := func(start, total int, cve string) string {
		return fmt.Sprintf(`{"startIndex":%d,"totalResults":%d,"vulnerabilities":[{"cve":{"id":%q,"published":"2026-01-01T00:00:00.000","lastModified":"2026-12-20T00:00:00.000"}}]}`, start, total, cve)
	}
	s.set("/nvd", page(0, 1, "CVE-2026-0001"))
	want(t, c.sync(t, id), "succeeded 1/0/0/0")
	want(t, c.sync(t, id), "succeeded 0/0/1/0")
	if last := s.asked[len(s.asked)-1]; !strings.Contains(last, "lastModStartDate") {
		t.Errorf("second run asked %s", last)
	}
	// A page that ends early or answers another position is not accepted.
	s.set("/nvd", page(5, 9, "CVE-2026-0002"))
	want(t, c.sync(t, id), "failed 0/0/0/0 invalid_format")
	if testdb.Value[bool](t, c.db, "SELECT position ? 'index' FROM source WHERE id=$1", id) {
		t.Error("a failed page moved the position")
	}
}

func keyOf(t *testing.T, db *pgxpool.Pool, doc string) string {
	return testdb.Value[string](t, db, `SELECT string_agg(v.key,' ' ORDER BY v.key) FROM document d JOIN document_vulnerability l ON l.document_id=d.id
 JOIN vulnerability v ON v.id=l.vulnerability_id WHERE d.external_id=$1`, doc)
}

func TestAliasesMergeOnlyWithProof(t *testing.T) {
	c, s := setup(t)
	id := c.add(t, "osv", s.url()+"/osv/")
	day := func(n int) string { return fmt.Sprintf("2026-12-%02dT00:00:00Z", n) }
	publish := func(n int, name, aliases string) {
		s.set("/osv/modified_id.csv", day(n)+","+name+"\n")
		s.set("/osv/"+name+".json", osvRecord(name, day(n), high, aliases))
		want(t, c.sync(t, id), "succeeded 1/0/0/0")
	}
	s.set("/osv/modified_id.csv", day(1)+",PYSEC-1\n")
	s.set("/osv/all.zip", archiveOf(t, osvRecord("PYSEC-1", day(1), high, `"GHSA-1"`)))
	want(t, c.sync(t, id), "succeeded 1/0/0/0")
	want(t, keyOf(t, c.db, "PYSEC-1"), "PYSEC-1")
	publish(2, "GHSA-1", `"CVE-2026-0001"`)
	want(t, keyOf(t, c.db, "PYSEC-1"), "CVE-2026-0001")
	publish(3, "GO-1", `"GHSA-1"`)
	want(t, keyOf(t, c.db, "GO-1"), "CVE-2026-0001")
	// A record naming two CVEs does not make them one vulnerability.
	publish(4, "GHSA-2", `"CVE-2026-0001","CVE-2026-0002"`)
	want(t, keyOf(t, c.db, "GHSA-2"), "CVE-2026-0001 CVE-2026-0002")
	publish(5, "GHSA-3", `"CVE-2026-0002"`)
	want(t, keyOf(t, c.db, "GHSA-3"), "CVE-2026-0002")
	want(t, testdb.Value[string](t, c.db, "SELECT count(*)||' '||count(merged_into) FROM vulnerability"), "3 1")
}
