package intelligence

import (
	"archive/zip"
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/net/html/charset"
	"pointer/server/internal/platform"
)

const (
	batchSize   = 200
	recordLimit = 8 << 20
	feedLimit   = 32 << 20
	// The first CVE List run covers recent changes. NVD supplies the full past.
	cveWindow = 7 * 24 * time.Hour
	nvdPages  = 15
	nvdSpan   = 110 * 24 * time.Hour
	// More changed records than this are cheaper to read from the full archive.
	osvSingles   = 2000
	archiveLimit = 2 << 30
	retryLimit   = 3
)

// NVD allows five anonymous requests in 30 seconds.
var nvdPause = 6500 * time.Millisecond

type source struct {
	ID            int64
	Kind, URL     string
	RedirectHosts []string
	Position      position
}

// position is where the next run continues. It is stored with the documents.
type position struct {
	validators
	Through time.Time      `json:"through,omitzero"`
	Started time.Time      `json:"started,omitzero"`
	Index   int            `json:"index,omitempty"`
	Total   int            `json:"total,omitempty"`
	Retry   map[string]int `json:"retry,omitempty"`
	NVDPage *nvdPageRetry  `json:"nvdPage,omitempty"`
	Gap     *gap           `json:"gap,omitempty"`
}

// An unnamed record can only be retried in the original page and time window.
// A shorter response must not silently resolve the last missing offset.
type nvdPageRetry struct {
	Attempts int `json:"attempts"`
	Last     int `json:"last"`
}

// gap is a time whose changes the source no longer lists. It stays until a
// bundle that covers it is imported.
type gap struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// sink keeps what a run reads. The server writes to its database, and the
// command line tool to the collection that it makes bundles from.
type sink interface {
	// save stores one batch together with the position that it completes.
	save(ctx context.Context, r *run, records []record, next position) (tally, error)
	// listed returns the entries of a catalog that still counted before.
	listed(ctx context.Context, r *run) ([]record, error)
}

type run struct {
	*Collector
	sink
	source   source
	id       int64
	tally    tally
	rejected []string
	from, to time.Time
	// again asks for another run without waiting for the interval.
	again bool
	// usable tells that a feed brought entries, whatever else it rejected.
	usable bool
}

// Collector owns the connection settings of all sources.
type Collector struct {
	*fetcher
	db *pgxpool.Pool
}

func New(db *pgxpool.Pool) (*Collector, error) {
	out, err := platform.NewOutbound()
	if err != nil {
		return nil, err
	}
	return &Collector{newFetcher(out), db}, nil
}

// NewCollector collects into a mirror only.
func NewCollector(out *platform.Outbound) *Collector { return &Collector{fetcher: newFetcher(out)} }

// Schedule queues sources that are due. An active job for a source is kept.
func (c *Collector) Schedule(ctx context.Context) {
	for ctx.Err() == nil {
		if platform.Ready(ctx, c.db) {
			_, err := c.db.Exec(ctx, `INSERT INTO job(kind,source_id) SELECT 'source.sync',id FROM source WHERE enabled AND next_run<=now()
 UNION ALL SELECT 'source.reparse',id FROM source WHERE reparse_after IS NOT NULL ON CONFLICT DO NOTHING`)
			if err != nil && ctx.Err() == nil {
				log.Print("source schedule unavailable")
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
}

func (c *Collector) Sync(ctx context.Context, j *platform.Job) (any, error) {
	into := &table{job: j}
	r := &run{Collector: c, sink: into}
	err := j.Write(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE fetch_run SET state='failed',error_code='interrupted',finished_at=now() WHERE source_id=$1 AND state='running'", j.SourceID); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `UPDATE source SET last_attempt=now(),next_run=now()+interval_minutes*interval '1 minute' WHERE id=$1
 RETURNING id,kind,url,redirect_hosts,position`, j.SourceID).Scan(&r.source.ID, &r.source.Kind, &r.source.URL, &r.source.RedirectHosts, &r.source.Position)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, "INSERT INTO fetch_run(source_id,job_id) VALUES($1,$2) RETURNING id", j.SourceID, j.ID).Scan(&into.run)
	})
	if err != nil {
		return nil, err
	}
	if err = r.read(ctx); err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		failure := platform.Failure{Code: "internal"}
		errors.As(err, &failure)
		// The schedule repeats a failed source, so the job itself is final.
		failure.Permanent = true
		if err = into.close(ctx, r, "failed", failure.Code); err != nil {
			return nil, err
		}
		return nil, failure
	}
	state, code := "succeeded", ""
	if len(r.rejected) > 0 {
		state = "partial"
	}
	if r.source.Position.Gap != nil {
		state, code = "partial", errGap.Code
	}
	if err = into.close(ctx, r, state, code); err != nil {
		return nil, err
	}
	if state == "partial" {
		return platform.Partial{Result: r.tally}, nil
	}
	return r.tally, nil
}

func (r *run) read(ctx context.Context) error {
	switch r.source.Kind {
	case "cve":
		return r.cve(ctx)
	case "nvd":
		return r.nvd(ctx)
	case "kev":
		return r.kev(ctx)
	case "osv":
		return r.osv(ctx)
	case "feed":
		return r.feed(ctx)
	}
	return errFormat
}

// table is the database of the server. Run is the row of the present attempt.
type table struct {
	job *platform.Job
	run int64
}

// close records the outcome. Only a complete run or a feed with usable entries
// moves the success time, and a failed attempt never overwrites it.
func (t *table) close(ctx context.Context, r *run, state, code string) error {
	return t.job.Write(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE fetch_run SET state=$2,error_code=nullif($3,''),finished_at=now(),rejected=$4,rejected_ids=coalesce($5::text[],'{}') WHERE id=$1`,
			t.run, state, code, r.tally.Rejected, r.rejected[:min(len(r.rejected), 50)])
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE source SET
  failures=CASE $2 WHEN 'failed' THEN failures+1 ELSE 0 END,
  last_success=CASE WHEN $2='succeeded' OR $4 THEN now() ELSE last_success END,
  next_run=CASE WHEN $3 THEN now() ELSE next_run END WHERE id=$1`, r.source.ID, state, r.again && state != "failed", r.usable && state != "failed")
		return err
	})
}

func (r *run) commit(ctx context.Context, records []record, next position) error {
	n, err := r.save(ctx, r, records, next)
	if err != nil {
		return err
	}
	r.tally.Added += n.Added
	r.tally.Revised += n.Revised
	r.tally.Unchanged += n.Unchanged
	r.source.Position = next
	return nil
}

func (t *table) save(ctx context.Context, r *run, records []record, next position) (n tally, err error) {
	err = t.job.Write(ctx, func(tx pgx.Tx) error {
		n, err = store(ctx, tx, t.job.ID, r.source.ID, records)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, "UPDATE fetch_run SET added=added+$2,revised=revised+$3,unchanged=unchanged+$4 WHERE id=$1", t.run, n.Added, n.Revised, n.Unchanged); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE source SET position=$2,covered_from=least(covered_from,$3),covered_to=greatest(covered_to,$4) WHERE id=$1`,
			r.source.ID, next, optional(r.from), optional(r.reached(next)))
		return err
	})
	return n, err
}

// reached is how far the coverage extends without a break.
func (r *run) reached(next position) time.Time {
	if next.Gap != nil {
		return time.Time{}
	}
	return r.to
}

func (t *table) listed(ctx context.Context, r *run) ([]record, error) {
	return listed(ctx, t.job.DB, r.source.ID)
}

func (r *run) reject(id string) {
	r.tally.Rejected++
	r.rejected = append(r.rejected, oneLine(id, 200))
}

// retryable tells whether an error concerns the record and not the source.
func retryable(err error) bool {
	return errors.Is(err, errFormat) || errors.Is(err, platform.Failure{Code: "http_404"})
}

// again counts one more failure of a record and forgets it after the last try.
func again(retry map[string]int, id string) {
	if retry[id]++; retry[id] >= retryLimit {
		delete(retry, id)
	}
}

func (r *run) kev(ctx context.Context) error {
	next := r.source.Position
	raw, err := r.fetcher.read(ctx, &r.source, r.source.URL, &next.validators, feedLimit)
	if err != nil {
		return err
	}
	if raw == nil {
		return r.commit(ctx, nil, next)
	}
	var catalog struct {
		DateReleased    string
		Count           int
		Vulnerabilities []json.RawMessage
	}
	if json.Unmarshal(raw, &catalog) != nil || catalog.Count != len(catalog.Vulnerabilities) || instant(catalog.DateReleased).IsZero() {
		return errFormat
	}
	// Entries carry no revision time of their own. The release time orders a
	// withdrawal and a later return of the same entry.
	r.to = instant(catalog.DateReleased)
	records := make([]record, 0, len(catalog.Vulnerabilities))
	present := map[string]bool{}
	for _, item := range catalog.Vulnerabilities {
		each, err := parseKEV(item)
		if err != nil {
			return errFormat
		}
		present[each.ID] = true
		each.Modified = r.to
		records = append(records, each)
		if r.from.IsZero() || each.Published.Before(r.from) {
			r.from = each.Published
		}
	}
	// The catalog is always complete, so a missing entry was withdrawn. A
	// catalog that suddenly loses half its entries is treated as damaged.
	old, err := r.listed(ctx, r)
	if err != nil {
		return err
	}
	if len(present) < len(old)/2 {
		return errShrink
	}
	records = append(records, missing(old, present, r.to)...)
	for part := range slices.Chunk(records, 1000) {
		if err := r.commit(ctx, part, r.source.Position); err != nil {
			return err
		}
	}
	return r.commit(ctx, nil, next)
}

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func listed(ctx context.Context, db querier, source int64) ([]record, error) {
	rows, err := db.Query(ctx, `SELECT d.external_id,v.title,v.body,v.url,v.published_at,v.raw FROM document d JOIN document_revision v ON v.id=d.revision_id
 WHERE d.source_id=$1 AND NOT v.withdrawn`, source)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (record, error) {
		e := record{Kind: "kev"}
		err := row.Scan(&e.ID, &e.Title, &e.Body, &e.URL, &e.Published, &e.Raw)
		e.Names = []string{e.ID}
		return e, err
	})
}

// missing turns the entries that a complete catalog no longer names into
// withdrawals as of its release.
func missing(old []record, present map[string]bool, released time.Time) (gone []record) {
	for _, e := range old {
		if !present[e.ID] {
			e.Withdrawn, e.Modified = true, released
			gone = append(gone, e)
		}
	}
	return gone
}

// feedLink and feedItem are the parts of RSS and Atom that this service reads.
type feedLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr"`
	Text string `xml:",chardata"`
}
type feedItem struct {
	Title       string     `xml:"title"`
	Links       []feedLink `xml:"link"`
	GUID        string     `xml:"guid"`
	ID          string     `xml:"id"`
	Description string     `xml:"description"`
	Encoded     string     `xml:"http://purl.org/rss/1.0/modules/content/ encoded"`
	Summary     string     `xml:"summary"`
	Content     string     `xml:"content"`
	PubDate     string     `xml:"pubDate"`
	Published   string     `xml:"published"`
	Updated     string     `xml:"updated"`
}

// article reads one entry of a feed. Without success it returns the best name
// for the entry.
func article(e feedItem) (record, string, bool) {
	var address string
	for _, l := range e.Links {
		if target := webLink(cmp.Or(strings.TrimSpace(l.Text), l.Href)); target != "" && (address == "" || l.Rel == "alternate") {
			address = target
		}
	}
	title := oneLine(plain(e.Title), 300)
	id := strings.TrimSpace(cmp.Or(e.GUID, e.ID, address))
	if title == "" || address == "" || len(id) > 1000 {
		return record{}, cmp.Or(id, title, "unnamed"), false
	}
	text := e.Encoded
	for _, other := range []string{e.Content, e.Description, e.Summary} {
		if len(other) > len(text) {
			text = other
		}
	}
	body := plain(text)
	original, _ := json.Marshal(e)
	return record{ID: id, Kind: "article", URL: address, Title: title, Body: body, Published: instant(cmp.Or(e.PubDate, e.Published, e.Updated)),
		Modified: instant(e.Updated), Mentions: mentionedCVEs(title, body), Raw: original}, id, true
}

func (r *run) feed(ctx context.Context) error {
	next := r.source.Position
	raw, err := r.fetcher.read(ctx, &r.source, r.source.URL, &next.validators, feedLimit)
	if err != nil {
		return err
	}
	r.to = time.Now()
	if raw == nil {
		return r.commit(ctx, nil, next)
	}
	var doc struct {
		XMLName xml.Name
		Items   []feedItem `xml:"channel>item"`
		Entries []feedItem `xml:"entry"`
	}
	decoder := xml.NewDecoder(strings.NewReader(string(raw)))
	decoder.CharsetReader = charset.NewReaderLabel
	if decoder.Decode(&doc) != nil || doc.XMLName.Local != "rss" && doc.XMLName.Local != "feed" {
		return errFormat
	}
	var records []record
	for _, e := range append(doc.Items, doc.Entries...) {
		each, name, ok := article(e)
		if !ok {
			r.reject(name)
			continue
		}
		records = append(records, each)
		if !each.Published.IsZero() && (r.from.IsZero() || each.Published.Before(r.from)) {
			r.from = each.Published
		}
	}
	slices.SortStableFunc(records, func(a, b record) int { return a.Published.Compare(b.Published) })
	// An entry that can never be read must not leave the source overdue.
	r.usable = len(records) > 0
	return r.commit(ctx, records, next)
}

type change struct {
	id string
	at time.Time
}

// singles downloads changed records in time order. A record that cannot be
// read is retried in later runs, then reported and dropped, so one damaged
// record neither hides behind a success nor blocks the source forever.
func (r *run) singles(ctx context.Context, changes []change, through time.Time, parse func([]byte) (record, error), locate func(string) string) error {
	pending := map[string]bool{}
	for _, c := range changes {
		pending[c.id] = true
	}
	retry := maps.Clone(r.source.Position.Retry)
	if retry == nil {
		retry = map[string]int{}
	}
	var earlier []change
	for id := range retry {
		if !pending[id] {
			earlier = append(earlier, change{id: id})
		}
	}
	changes = append(earlier, changes...)
	for start := 0; start < len(changes); start += batchSize {
		part := changes[start:min(start+batchSize, len(changes))]
		records, failures := make([]record, len(part)), make([]error, len(part))
		var wg sync.WaitGroup
		slots := make(chan struct{}, 8)
		for i, c := range part {
			slots <- struct{}{}
			wg.Go(func() {
				defer func() { <-slots }()
				raw, err := r.fetcher.read(ctx, &r.source, locate(c.id), nil, recordLimit)
				if err == nil {
					records[i], err = parse(raw)
				}
				failures[i] = err
			})
		}
		wg.Wait()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var usable []record
		failed := 0
		for i, err := range failures {
			id := part[i].id
			if err == nil {
				usable = append(usable, records[i])
				delete(retry, id)
				continue
			}
			// A record known to be bad says nothing about the source.
			if retry[id] == 0 || !retryable(err) {
				failed++
			}
			r.reject(id)
			again(retry, id)
		}
		// Many failures mean that the source is down, not that records are bad.
		if failed > 20 && failed > len(part)/2 {
			return failures[slices.IndexFunc(failures, func(err error) bool { return err != nil })]
		}
		next := r.source.Position
		next.Retry = retry
		if end := start + len(part); end < len(changes) && !changes[end].at.IsZero() {
			next.Through = changes[end].at.Add(-time.Millisecond)
		} else if end >= len(changes) {
			next.Through = through
		}
		r.to = next.Through
		if err := r.commit(ctx, usable, next); err != nil {
			return err
		}
	}
	if len(changes) == 0 {
		next := r.source.Position
		next.Through, r.to = through, through
		return r.commit(ctx, nil, next)
	}
	return nil
}

// cve reads the change log only as far as the last position. The log lists the
// newest change first and is large.
func (r *run) cve(ctx context.Context) error {
	since := r.source.Position.Through
	if since.IsZero() {
		since = time.Now().Add(-cveWindow)
		r.from = since
	}
	body, err := r.open(ctx, &r.source, r.source.URL, nil, 256<<20)
	if err != nil {
		return err
	}
	defer body.Close()
	d := json.NewDecoder(body)
	broken := func(err error) error {
		var failure platform.Failure
		if errors.As(platform.NetworkError(err), &failure) && failure.Code != "network" {
			return failure
		}
		return errFormat
	}
	if token, err := d.Token(); err != nil {
		return broken(err)
	} else if token != json.Delim('[') {
		return errFormat
	}
	latest := map[string]time.Time{}
	through := since
	var oldest time.Time
	reached := false
	for d.More() {
		var entry struct {
			FetchTime    string
			New, Updated []struct{ CVEID string }
		}
		if err := d.Decode(&entry); err != nil {
			return broken(err)
		}
		at := instant(entry.FetchTime)
		if at.IsZero() {
			return errFormat
		}
		if !at.After(since) {
			reached = true
			break
		}
		through, oldest = maxTime(through, at), at
		for _, item := range append(entry.New, entry.Updated...) {
			if !isCVE(item.CVEID) {
				return errFormat
			}
			if _, seen := latest[item.CVEID]; !seen {
				latest[item.CVEID] = at
			}
		}
	}
	if !reached {
		// A cut log looks like a short one until its end is read.
		if _, err := d.Token(); err != nil {
			return broken(err)
		}
	}
	if !reached && !r.source.Position.Through.IsZero() {
		if oldest.IsZero() {
			return errFormat
		}
		missed := gap{since, oldest}
		if old := r.source.Position.Gap; old != nil {
			missed.From = old.From
		}
		r.source.Position.Gap = &missed
	}
	body.Close()
	changes := make([]change, 0, len(latest))
	for id, at := range latest {
		changes = append(changes, change{id, at})
	}
	slices.SortFunc(changes, func(a, b change) int { return cmp.Or(a.at.Compare(b.at), cmp.Compare(a.id, b.id)) })
	base := r.source.URL[:strings.LastIndex(r.source.URL, "/")+1]
	return r.singles(ctx, changes, through, parseCVE, func(id string) string {
		parts := strings.Split(id, "-")
		number := parts[2]
		return fmt.Sprintf("%s%s/%sxxx/%s.json", base, parts[1], number[:max(len(number)-3, 1)], id)
	})
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// nvd first pages through the whole database across several runs, then asks
// for modifications since the time that first pass began.
func (r *run) nvd(ctx context.Context) error {
	if at := r.source.Position; !at.Through.IsZero() && at.Index == 0 && at.NVDPage == nil {
		if err := r.nvdRetries(ctx); err != nil {
			return err
		}
	}
	for page := range nvdPages {
		if page > 0 {
			if err := pause(ctx); err != nil {
				return err
			}
		}
		next := r.source.Position
		next.Retry = maps.Clone(next.Retry)
		query := url.Values{"resultsPerPage": {"2000"}, "startIndex": {fmt.Sprint(next.Index)}}
		if next.Started.IsZero() {
			next.Started = time.Now().UTC()
		}
		end := next.Started
		if !next.Through.IsZero() {
			if limit := next.Through.Add(nvdSpan); end.After(limit) {
				end = limit
			}
			query.Set("lastModStartDate", next.Through.Format("2006-01-02T15:04:05.000Z"))
			query.Set("lastModEndDate", end.Format("2006-01-02T15:04:05.000Z"))
		}
		result, err := r.nvdPage(ctx, query, 256<<20)
		if err != nil {
			return err
		}
		if result.StartIndex != next.Index {
			return errFormat
		}
		var records []record
		lastBad := -1
		for i, item := range result.Vulnerabilities {
			each, err := parseNVD(compactJSON(item.CVE))
			if err != nil {
				var named struct{ ID string }
				if json.Unmarshal(item.CVE, &named); !isCVE(named.ID) {
					lastBad = i
					r.reject(fmt.Sprintf("index %d", next.Index+i))
				} else if !slices.Contains(r.rejected, named.ID) {
					r.reject(named.ID)
					if next.Retry == nil {
						next.Retry = map[string]int{}
					}
					next.Retry[named.ID] = max(1, next.Retry[named.ID])
				}
				continue
			}
			records = append(records, each)
			delete(next.Retry, each.ID)
			if next.Through.IsZero() && (r.from.IsZero() || each.Published.Before(r.from)) {
				r.from = each.Published
			}
		}
		size := len(result.Vulnerabilities)
		attempts := 1
		if pending := next.NVDPage; pending != nil {
			attempts += pending.Attempts
			if pending.Last >= size {
				lastBad = pending.Last
				r.reject(fmt.Sprintf("index %d", next.Index+lastBad))
			}
		}
		if size == 0 && next.Index < result.TotalResults {
			return errFormat
		}
		next.Total = result.TotalResults
		for part := range slices.Chunk(records, batchSize*2) {
			if err := r.commit(ctx, part, r.source.Position); err != nil {
				return err
			}
		}
		if lastBad >= 0 {
			if attempts < retryLimit {
				next.NVDPage = &nvdPageRetry{Attempts: attempts, Last: lastBad}
				return r.commit(ctx, nil, next)
			}
			// Keep collecting later pages without claiming continuous coverage.
			from := next.Through
			if next.Gap != nil {
				from = next.Gap.From
			}
			next.Gap = &gap{From: from, To: end}
		}
		next.NVDPage = nil
		next.Index += size
		done := next.Index >= result.TotalResults
		if done {
			r.to = end
			next = position{Through: end, Retry: next.Retry, Gap: next.Gap}
		}
		if err := r.commit(ctx, nil, next); err != nil {
			return err
		}
		if done && time.Since(end) < time.Hour {
			return nil
		}
	}
	r.again = true
	return nil
}

func pause(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(nvdPause):
		return nil
	}
}

type nvdResult struct {
	StartIndex, TotalResults int
	Vulnerabilities          []nvdItem
}

// Decode each envelope independently so a scalar in the array cannot discard
// valid siblings or prevent the page retry budget from taking effect.
type nvdItem struct{ CVE json.RawMessage }

func (item *nvdItem) UnmarshalJSON(raw []byte) error {
	type envelope nvdItem
	if json.Unmarshal(raw, (*envelope)(item)) != nil {
		item.CVE = nil
	}
	return nil
}

func (r *run) nvdPage(ctx context.Context, query url.Values, limit int64) (result nvdResult, err error) {
	raw, err := r.fetcher.read(ctx, &r.source, r.source.URL+"?"+query.Encode(), nil, limit)
	if err == nil && json.Unmarshal(raw, &result) != nil {
		err = errFormat
	}
	return result, err
}

// nvdRetries asks for damaged records by their number, those with the fewest
// attempts first. The rate limit leaves some of a long list to later runs.
func (r *run) nvdRetries(ctx context.Context) error {
	waiting := r.source.Position.Retry
	ids := slices.SortedFunc(maps.Keys(waiting), func(a, b string) int { return cmp.Or(cmp.Compare(waiting[a], waiting[b]), cmp.Compare(a, b)) })
	for _, id := range ids[:min(len(ids), nvdPages)] {
		result, err := r.nvdPage(ctx, url.Values{"cveId": {id}}, recordLimit)
		if err != nil && !retryable(err) {
			return err
		}
		next := r.source.Position
		next.Retry = maps.Clone(next.Retry)
		var records []record
		if err == nil && len(result.Vulnerabilities) == 1 {
			if each, err := parseNVD(compactJSON(result.Vulnerabilities[0].CVE)); err == nil && each.ID == id {
				records = append(records, each)
			}
		}
		if len(records) > 0 {
			delete(next.Retry, id)
		} else {
			r.reject(id)
			again(next.Retry, id)
		}
		if err := r.commit(ctx, records, next); err != nil {
			return err
		}
		if err := pause(ctx); err != nil {
			return err
		}
	}
	return nil
}

// osv reads the ecosystem archive once and then only records listed as changed.
func (r *run) osv(ctx context.Context) error {
	since := r.source.Position.Through
	base := strings.TrimSuffix(r.source.URL, "/") + "/"
	body, err := r.open(ctx, &r.source, base+"modified_id.csv", nil, 256<<20)
	if err != nil {
		return err
	}
	defer body.Close()
	var changes []change
	var through time.Time
	lines := bufio.NewScanner(body)
	for lines.Scan() {
		stamp, id, ok := strings.Cut(strings.TrimSpace(lines.Text()), ",")
		at := instant(stamp)
		id = path.Base(id)
		if !ok || at.IsZero() || id == "." || id == "/" {
			// A lost connection leaves half a line.
			if err := lines.Err(); err != nil {
				return platform.NetworkError(err)
			}
			return errFormat
		}
		through = maxTime(through, at)
		if since.IsZero() || !at.After(since) {
			break
		}
		if changes = append(changes, change{id, at}); len(changes) > osvSingles {
			break
		}
	}
	if err := lines.Err(); err != nil {
		return platform.NetworkError(err)
	}
	body.Close()
	if through.IsZero() {
		return errFormat
	}
	if since.IsZero() || len(changes) > osvSingles {
		return r.archive(ctx, base+"all.zip", through)
	}
	slices.Reverse(changes)
	return r.singles(ctx, changes, through, parseOSV, func(id string) string { return base + url.PathEscape(id) + ".json" })
}

func (r *run) archive(ctx context.Context, address string, through time.Time) error {
	body, err := r.open(ctx, &r.source, address, nil, archiveLimit)
	if err != nil {
		return err
	}
	defer body.Close()
	file, err := os.CreateTemp("", "archive")
	if err != nil {
		return platform.Failure{Code: "storage"}
	}
	defer os.Remove(file.Name())
	defer file.Close()
	size, err := io.Copy(file, body)
	if err != nil {
		return platform.NetworkError(err)
	}
	archive, err := zip.NewReader(file, size)
	if err != nil {
		return errFormat
	}
	retry := map[string]int{}
	var records []record
	for i, entry := range archive.File {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		each, err := unpack(entry)
		if err != nil {
			id := strings.TrimSuffix(path.Base(entry.Name), ".json")
			r.reject(id)
			retry[id] = r.source.Position.Retry[id]
			again(retry, id)
		} else {
			records = append(records, each)
			if !each.Published.IsZero() && (r.from.IsZero() || each.Published.Before(r.from)) {
				r.from = each.Published
			}
		}
		if len(records) == batchSize*2 || i == len(archive.File)-1 {
			if err := r.commit(ctx, records, r.source.Position); err != nil {
				return err
			}
			records = records[:0]
		}
	}
	if len(archive.File) == 0 || r.tally.Rejected > len(archive.File)/2 {
		return errFormat
	}
	r.to = through
	return r.commit(ctx, nil, position{Through: through, Retry: retry})
}

func unpack(entry *zip.File) (record, error) {
	if entry.UncompressedSize64 > recordLimit {
		return record{}, errTooLarge
	}
	body, err := entry.Open()
	if err != nil {
		return record{}, errFormat
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, recordLimit))
	if err != nil {
		return record{}, errFormat
	}
	return parseOSV(raw)
}
