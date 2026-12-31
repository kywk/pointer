package intelligence_test

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"pointer/server/internal/bundle"
	"pointer/server/internal/identity"
	"pointer/server/internal/intelligence"
	"pointer/server/internal/mirror"
	"pointer/server/internal/platform"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

type world struct {
	t       *testing.T
	c       *intelligence.Collector
	site    intelligence.Site
	sources []bundle.Source
	key     ed25519.PrivateKey
	root    *testapi.Client // At the isolated site.
	state   string
	made    int
}

// The isolated site has a database of its own.
func isolated(t *testing.T) *world {
	c, site := intelligence.Setup(t)
	db := testdb.New(t)
	s := testapi.New(t, db, intelligence.Register, func(m *http.ServeMux, auth *identity.Server) { intelligence.RegisterImports(m, auth, 1<<20) })
	security := s.Account("security", map[string]any{"roles": []string{"security_admin"}})
	open, key, _ := ed25519.GenerateKey(rand.Reader)
	text, _ := bundle.PublicPEM(open)
	signer := map[string]any{"name": "連網主機", "publicKey": string(text)}
	s.Root.Do("POST", "intelligence/signers", signer, 403)
	security.Do("POST", "intelligence/signers", signer, 200)
	security.Do("POST", "intelligence/signers", signer, 409)
	security.Do("POST", "intelligence/imports?name=x", testapi.Upload{Type: "application/zip", Body: []byte("x")}, 403, "Idempotency-Key", rand.Text())
	w := &world{t: t, c: c, site: site, key: key, root: s.Root, state: t.TempDir()}
	for _, kind := range []string{"osv", "kev", "feed"} {
		w.sources = append(w.sources, bundle.Source{Name: "合成 " + kind, Kind: kind, URL: site.Address() + "/" + kind + map[string]string{"osv": "/"}[kind]})
	}
	return w
}

func (w *world) db() *pgxpool.Pool { return w.root.DB }

func (w *world) kev(released string, ids ...string) {
	items := make([]string, len(ids))
	for i, id := range ids {
		items[i] = fmt.Sprintf(`{"cveID":%q,"vulnerabilityName":"n","dateAdded":"2026-12-01"}`, id)
	}
	w.site.Set("/kev", fmt.Sprintf(`{"dateReleased":%q,"count":%d,"vulnerabilities":[%s]}`, released, len(ids), strings.Join(items, ",")))
}

func (w *world) osv(modified string, records ...string) {
	w.site.Set("/osv/all.zip", intelligence.ArchiveOf(w.t, records...))
	w.site.Set("/osv/modified_id.csv", modified+",T-1\n")
	w.site.Set("/osv/T-1.json", records[0])
}

func (w *world) news(guids ...string) {
	var items string
	for _, id := range guids {
		items += "<item><title>報導 " + id + " CVE-2026-0001 &lt;b&gt;</title><link>https://news.example/" + id + "</link><guid>" + id + "</guid><pubDate>Tue, 01 Dec 2026 00:00:00 GMT</pubDate></item>"
	}
	w.site.Set("/feed", `<rss version="2.0"><channel>`+items+"</channel></rss>")
}

// create makes a bundle from the collection in the state directory.
func (w *world) create(base int64, change ...func(*mirror.Request)) ([]byte, error) {
	w.t.Helper()
	store, err := mirror.Open(w.state)
	if err != nil {
		w.t.Fatal(err)
	}
	defer store.Close()
	w.made++
	q := mirror.Request{Sources: w.sources, Base: base, Key: w.key, Out: filepath.Join(w.t.TempDir(), "bundle"), Log: w.t.Logf}
	for _, fn := range change {
		fn(&q)
	}
	if _, err = store.Create(w.t.Context(), w.c, q); err != nil {
		if _, missing := os.Stat(q.Out); missing == nil {
			w.t.Error("a failed run left a bundle")
		}
		return nil, err
	}
	body, err := os.ReadFile(q.Out)
	if err != nil {
		w.t.Fatal(err)
	}
	return body, nil
}

func (w *world) must(base int64, change ...func(*mirror.Request)) []byte {
	w.t.Helper()
	body, err := w.create(base, change...)
	if err != nil {
		w.t.Fatal(err)
	}
	return body
}

// load uploads a bundle and returns the state, the reason and the counts.
func (w *world) load(body []byte) (string, map[string]any) {
	w.t.Helper()
	id := int64(w.root.Do("POST", "intelligence/imports?name=bundle.zip", testapi.Upload{Type: "application/zip", Body: body}, 202, "Idempotency-Key", rand.Text())["importId"].(float64))
	platform.Drain(w.t.Context(), w.db(), platform.Lane{"bundle.import": intelligence.Import})
	out := w.root.Do("GET", fmt.Sprintf("intelligence/imports/%d", id), nil, 200)
	if n := testdb.Value[int](w.t, w.db(), "SELECT count(*) FROM bundle_part"); n != 0 {
		w.t.Errorf("%d parts were left", n)
	}
	get := func(path string) string { return testapi.Get(out, path) }
	if get("state") != "succeeded" {
		return get("state") + " " + get("errorCode"), out
	}
	return fmt.Sprintf("%s/%s/%s %s", get("result.added"), get("result.revised"), get("result.unchanged"), get("result.repeated")), out
}

func (w *world) expect(body []byte, want string) map[string]any {
	w.t.Helper()
	got, out := w.load(body)
	if got != want {
		w.t.Fatalf("got %q, want %q: %v", got, want, out)
	}
	return out
}

// Everything that matching and readers use, without local numbers and times.
const contents = `SELECT coalesce(string_agg(x::text,E'\n' ORDER BY x::text),'') FROM (
 SELECT s.kind,d.external_id,d.search,d.exploitation,r.title,r.body,r.url,r.published_at,r.modified_at,r.withdrawn,r.origins,encode(r.digest,'hex'),encode(r.raw,'hex'),
  (SELECT string_agg(concat_ws('|',package_key,name,release,otherwise,conditional,spans),';' ORDER BY id) FROM affected_package WHERE revision_id=r.id),
  (SELECT string_agg(concat_ws('|',package_key,origin,cvss,vector,base),';' ORDER BY id) FROM score_revision WHERE revision_id=r.id),
  (SELECT string_agg(concat_ws('|',v.key,v.score,v.kev,v.title),';' ORDER BY v.key) FROM document_vulnerability l JOIN vulnerability v ON v.id=l.vulnerability_id WHERE l.document_id=d.id)
 FROM document d JOIN document_revision r ON r.id=d.revision_id JOIN source s ON s.id=d.source_id) x`

// diff keeps a failure readable.
func diff(a, b string) string {
	x, y := strings.Split(a, "\n"), strings.Split(b, "\n")
	for i := range min(len(x), len(y)) {
		if x[i] != y[i] {
			return fmt.Sprintf("%.300s\n%.300s", x[i], y[i])
		}
	}
	return fmt.Sprintf("%d and %d documents", len(x), len(y))
}

func TestBundlesBringTheSameAsAConnection(t *testing.T) {
	w := isolated(t)
	direct := map[string]int64{}
	for _, s := range w.sources {
		direct[s.Kind] = w.c.Add(t, s.Kind, s.URL)
		testdb.Exec(t, w.db(), "INSERT INTO source(name,kind,url,trust,interval_minutes) VALUES($1,$2,$3,'B',60)", s.Name, s.Kind, s.URL)
	}
	compare := func() {
		t.Helper()
		for _, id := range direct {
			w.c.SyncOnce(t, id)
		}
		here, there := testdb.Value[string](t, w.db(), contents), testdb.Value[string](t, w.c.Database(), contents)
		if here != there || here == "" {
			t.Errorf("the isolated site differs: %s", diff(here, there))
		}
	}
	w.osv("2026-12-20T00:00:00Z", intelligence.OSVRecord("T-1", "2026-12-20T00:00:00Z", intelligence.High, `"CVE-2026-0001"`),
		intelligence.OSVRecord("T-2", "2026-12-19T00:00:00Z", intelligence.High, ""))
	w.kev("2026-12-20T00:00:00Z", "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003")
	w.news("1", "2")
	full := w.must(0)
	out := w.expect(full, "7/0/0 false")
	compare()
	if got := testapi.Get(out, "bundle.version") + " " + testapi.Get(out, "bundle.documents") + " " + testapi.Get(out, "signer"); got != "1 7 連網主機" {
		t.Error(got)
	}
	// An archive is not news, although it arrived just now.
	if n := testdb.Value[int](t, w.db(), "SELECT count(*) FROM vulnerability WHERE noted_at>now()-interval '1 day'"); n != 0 {
		t.Errorf("%d old vulnerabilities became news", n)
	}
	w.osv("2026-12-21T00:00:00Z", intelligence.OSVRecord("T-1", "2026-12-21T00:00:00Z", intelligence.Critical, `"CVE-2026-0001"`))
	w.kev("2026-12-21T00:00:00Z", "CVE-2026-0001", "CVE-2026-0003")
	w.news("2", "3")
	second := w.must(1)
	w.expect(second, "1/2/0 false")
	compare()
	jobs := testdb.Value[int](t, w.db(), "SELECT count(*) FROM job WHERE kind='match'")
	again := w.expect(second, "0/0/0 true")
	if testapi.Get(again, "repeats") != "2" || testdb.Value[int](t, w.db(), "SELECT count(*) FROM job WHERE kind='match'") != jobs {
		t.Error("the repeated bundle had an effect")
	}

	// Another collection never saw the withdrawn entry. Its full bundle still
	// ends it, and counts what is known as unchanged.
	w.state = t.TempDir()
	w.kev("2026-12-22T00:00:00Z", "CVE-2026-0003")
	w.osv("2026-12-21T00:00:00Z", intelligence.OSVRecord("T-1", "2026-12-21T00:00:00Z", intelligence.Critical, `"CVE-2026-0001"`))
	w.expect(w.must(0), "0/1/4 false")
	compare()
}

func TestBundleClosesTheGapThatItCovers(t *testing.T) {
	w := isolated(t)
	w.sources = []bundle.Source{{Name: "合成 cve", Kind: "cve", URL: w.site.Address() + "/cves/deltaLog.json"}}
	testdb.Exec(t, w.db(), "INSERT INTO source(name,kind,url,interval_minutes) VALUES($1,'cve',$2,60)", w.sources[0].Name, w.sources[0].URL)
	w.site.Set("/cves/2026/0xxx/CVE-2026-0001.json", `{"cveMetadata":{"cveId":"CVE-2026-0001","state":"PUBLISHED"},"containers":{"cna":{"title":"t"}}}`)
	// The collection begins seven days before its first run.
	for _, c := range []struct{ days, counts, state string }{{"30", "1/0/0 false", "true false"}, {"5", "0/0/1 false", "false true"}} {
		w.site.Set("/cves/deltaLog.json", fmt.Sprintf(`[{"fetchTime":%q,"new":[{"cveId":"CVE-2026-0001"}]},{"fetchTime":"2026-01-01T00:00:00Z"}]`, time.Now().UTC().Format(time.RFC3339)))
		testdb.Exec(t, w.db(), `UPDATE source SET position=jsonb_build_object('gap',jsonb_build_object('from',now()-$1::text::int*interval '1 day','to',now())) WHERE url=$2`, c.days, w.sources[0].URL)
		w.expect(w.must(0), c.counts)
		if got := testdb.Value[string](t, w.db(), "SELECT concat_ws(' ',(position ? 'gap')::text,(last_success IS NOT NULL)::text) FROM source WHERE url=$1", w.sources[0].URL); got != c.state {
			t.Errorf("a gap of %s days: got %q, want %q", c.days, got, c.state)
		}
	}
}

func TestRefusedBundlesChangeNothing(t *testing.T) {
	w := isolated(t)
	w.osv("2026-12-20T00:00:00Z", intelligence.OSVRecord("T-1", "2026-12-20T00:00:00Z", intelligence.High, `"CVE-2026-0001"`))
	w.kev("2026-12-19T00:00:00Z", "CVE-2026-0001")
	w.news("1")
	w.expect(w.must(0), "3/0/0 false")
	// The signature does not make an unknown source trustworthy.
	if got := testdb.Value[string](t, w.db(), "SELECT string_agg(DISTINCT trust||enabled,',') FROM source WHERE name LIKE '合成%'"); got != "Cfalse" {
		t.Error(got)
	}
	before := func() string {
		return testdb.Value[string](t, w.db(), contents) + testdb.Value[string](t, w.db(), "SELECT string_agg(concat_ws(' ',name,position,covered_to,imported_at),',' ORDER BY id) FROM source") +
			testdb.Value[string](t, w.db(), "SELECT concat(count(*),max(id)) FROM fetch_run")
	}
	refused := func(name string, body []byte, want string, facts ...string) {
		t.Helper()
		kept := before()
		got, out := w.load(body)
		if got != "failed "+want {
			t.Errorf("%s: %s", name, got)
		}
		for i := 0; i < len(facts); i += 2 {
			if testapi.Get(out, facts[i]) != facts[i+1] {
				t.Errorf("%s: %s is %s", name, facts[i], testapi.Get(out, facts[i]))
			}
		}
		if before() != kept {
			t.Errorf("%s changed the data", name)
		}
	}
	w.kev("2026-12-22T00:00:00Z", "CVE-2026-0001")
	w.news("1", "2")
	second := w.must(1)
	w.news("1", "2", "3")
	third := w.must(2)
	refused("missing base", third, "missing_base", "detail.present", "1", "detail.base", "2", "bundle.version", "3")
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	own := w.key
	w.key = stranger
	fourth := w.must(0)
	w.key = own
	refused("stranger", fourth, "untrusted_signer", "bundle", "<nil>", "detail.fingerprint", bundle.Fingerprint(stranger.Public().(ed25519.PublicKey)))
	refused("no bundle", []byte("PK nothing"), "bundle_format")
	damaged := bytes.Clone(second)
	damaged[bytes.Index(damaged, []byte("03-feed.jsonl"))+60] ^= 1
	refused("damaged", damaged, "bundle_damaged", "bundle.version", "2")
	refused("forged", w.edit(second, `"version": 2`, `"version": 9`, false), "invalid_signature", "bundle", "<nil>")
	refused("newer format", w.edit(second, bundle.Format, "pointer-bundle/2", true), "bundle_unsupported")
	refused("odd source", w.edit(second, "https://", "http://", true), "bundle_format")

	// OSV reaches the start of the delta, but KEV is a day short.
	refused("coverage gap", w.edit(second, `"coveredFrom": "2026-12-01`, `"coveredFrom": "2026-12-20`, true),
		"history_gap", "detail.source", "合成 kev", "detail.coveredTo", "2026-12-19T00:00:00Z")
	w.expect(second, "1/0/0 false")
	w.expect(third, "1/0/0 false")
	refused("same name, other content", w.edit(third, `"version": 3`, `"version": 4`, true), "bundle_conflict")
	fifth, sixth := w.must(0), w.must(0)
	w.expect(sixth, "0/0/5 false")
	refused("older version", fifth, "bundle_outdated", "detail.present", "6")

	// Another collection may take over, but only with everything and only forward.
	w.state = t.TempDir()
	w.osv("2026-12-19T00:00:00Z", intelligence.OSVRecord("T-1", "2026-12-19T00:00:00Z", intelligence.High, `"CVE-2026-0001"`))
	refused("behind", w.must(0), "source_outdated", "detail.source", "合成 osv")
	w.osv("2026-12-21T00:00:00Z", intelligence.OSVRecord("T-1", "2026-12-21T00:00:00Z", intelligence.High, `"CVE-2026-0001"`))
	refused("other series", w.must(1), "missing_base", "detail.present", "<nil>")
	good := w.must(0)
	testdb.Exec(t, w.db(), "UPDATE source SET enabled=true WHERE name='合成 kev'")
	refused("online", good, "source_online", "detail.source", "合成 kev")
	testdb.Exec(t, w.db(), "UPDATE source SET enabled=false,url=url||'x' WHERE name='合成 kev'")
	refused("other address", good, "source_name_taken", "detail.source", "合成 kev")
	testdb.Exec(t, w.db(), "UPDATE source SET url=rtrim(url,'x') WHERE name='合成 kev'")
	testdb.Exec(t, w.db(), "UPDATE bundle_signer SET revoked_at=now(),revoked_by=added_by")
	refused("revoked", good, "untrusted_signer")
}

func TestSlowUploadHoldsNothing(t *testing.T) {
	s := testapi.New(t, testdb.New(t), func(m *http.ServeMux, auth *identity.Server) { intelligence.RegisterImports(m, auth, 1<<20) })
	slow := s.Account("slow", map[string]any{"roles": []string{"system_admin"}})
	id := testapi.Value[int64](s, "SELECT id FROM account WHERE name='slow'")
	key := rand.Text()
	send := func(status int, during func()) map[string]any {
		return slow.Do("POST", "intelligence/imports?name=x", testapi.Upload{Type: "application/zip", Body: []byte("x"), During: during}, status, "Idempotency-Key", key)
	}
	first := send(202, func() {
		if n := s.DB.Stat().AcquiredConns(); n != 0 {
			t.Errorf("%d connections held", n)
		}
	})
	if again := send(202, nil); again["importId"] != first["importId"] {
		t.Error("the repeated upload was stored again")
	}
	key = rand.Text()
	send(401, func() { s.Root.Do("DELETE", fmt.Sprintf("admin/accounts/%d/sessions", id), nil, 200) })
	if n := testapi.Value[int](s, "SELECT count(*) FROM bundle_import"); n != 1 {
		t.Errorf("%d imports", n)
	}
}

// edit changes the text of the manifest and signs it again on request.
func (w *world) edit(body []byte, old, new string, sign bool) []byte {
	w.t.Helper()
	in, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		w.t.Fatal(err)
	}
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	var manifest []byte
	for _, f := range in.File {
		r, _ := f.Open()
		text, _ := io.ReadAll(r)
		switch {
		case f.Name == "manifest.json":
			text = bytes.ReplaceAll(text, []byte(old), []byte(new))
			manifest = text
		case f.Name == "manifest.sig" && sign:
			text = ed25519.Sign(w.key, manifest)
		}
		file, _ := z.Create(f.Name)
		file.Write(text)
	}
	z.Close()
	return out.Bytes()
}

func TestCollectionSurvivesFailures(t *testing.T) {
	w := isolated(t)
	w.osv("2026-12-20T00:00:00Z", intelligence.OSVRecord("T-1", "2026-12-20T00:00:00Z", intelligence.High, ""))
	w.kev("2026-12-20T00:00:00Z", "CVE-2026-0001")
	if _, err := w.create(0); err == nil {
		t.Fatal("a missing source went unnoticed")
	}
	// A source that recovers in time does not stop the run.
	w.site.Set("/kev", "{")
	recovered := false
	if _, err := w.create(0, func(q *mirror.Request) {
		q.Pauses = []time.Duration{time.Millisecond}
		q.Log = func(format string, args ...any) {
			if strings.Contains(format, "failed with") && args[0] == "合成 kev" {
				w.kev("2026-12-20T00:00:00Z", "CVE-2026-0001")
			}
			recovered = recovered || strings.Contains(format, "new") && args[0] == "合成 kev"
		}
	}); err == nil || !recovered {
		t.Fatal(err, recovered)
	}
	// What the failed run stored still belongs to the next bundle.
	stale := func(q *mirror.Request) { q.AllowStale = true }
	out := w.expect(w.must(0, stale), "2/0/0 false")
	if got := testapi.Get(out, "bundle.version") + testapi.Get(out, "bundle.sources.2"); got != "1missing" {
		t.Error(got)
	}
	w.news("1")
	w.kev("2026-12-21T00:00:00Z", "CVE-2026-0001", "CVE-2026-0002")
	w.site.Set("/osv/modified_id.csv", "")
	out = w.expect(w.must(1, stale), "2/0/0 false")
	if got := testapi.Get(out, "bundle.sources.0.documents") + " " + testapi.Get(out, "bundle.sources.0.coveredTo") + " " + testapi.Get(out, "bundle.coveredTo"); got != "0 2026-12-20T00:00:00Z 2026-12-20T00:00:00+00:00" {
		t.Error(got)
	}
	if _, err := w.create(9); err == nil {
		t.Error("an unknown base was accepted")
	}
	// A week without news from the connected host is an outage, not calm.
	testdb.Exec(t, w.db(), "UPDATE source SET collected_at=now()-interval '8 days' WHERE name='合成 osv'")
	if got := testapi.Get(w.root.Do("GET", "sources?overdue=true", nil, 200), "items.0.name"); got != "合成 osv" {
		t.Error(got)
	}
}

func TestDefaultsAreTheSourcesOfANewSite(t *testing.T) {
	db := testdb.New(t)
	var sources []bundle.Source
	if err := json.Unmarshal(mirror.Defaults, &sources); err != nil {
		t.Fatal(err)
	}
	var here []string
	for _, s := range sources {
		here = append(here, s.Name+" "+s.Kind+" "+s.URL)
	}
	if there := testdb.Value[[]string](t, db, "SELECT array_agg(concat_ws(' ',name,kind,url) ORDER BY id) FROM source WHERE name<>'BleepingComputer'"); !slices.Equal(here, there) {
		t.Errorf("%v\n%v", here, there)
	}
}
