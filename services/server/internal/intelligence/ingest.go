package intelligence

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/bundle"
	"pointer/server/internal/platform"
)

type tally struct {
	Added     int `json:"added"`
	Revised   int `json:"revised"`
	Unchanged int `json:"unchanged"`
	Rejected  int `json:"rejected"`
}

// store saves new documents and revisions, links their vulnerabilities and
// queues matching for them in the caller's transaction. Input that repeats the
// current revision, or is older than it, changes nothing.
func store(ctx context.Context, tx pgx.Tx, jobID, sourceID int64, records []record) (n tally, err error) {
	// Sources overlap in the vulnerabilities they name. Taking turns avoids
	// duplicate creation and lock cycles between concurrent downloads.
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext('intelligence.store'))"); err != nil {
		return n, err
	}
	latest := map[string]int{}
	for i, r := range records {
		latest[r.ID] = i
	}
	ids := make([]string, 0, len(latest))
	for id := range latest {
		ids = append(ids, id)
	}
	type current struct {
		digest   []byte
		modified *time.Time
	}
	known := map[string]current{}
	rows, err := tx.Query(ctx, `SELECT d.external_id,r.digest,r.modified_at FROM document d JOIN document_revision r ON r.id=d.revision_id
 WHERE d.source_id=$1 AND d.external_id=ANY($2)`, sourceID, ids)
	if err != nil {
		return n, err
	}
	var id string
	var c current
	if _, err = pgx.ForEachRow(rows, []any{&id, &c.digest, &c.modified}, func() error { known[id] = c; c = current{}; return nil }); err != nil {
		return n, err
	}
	var changed []record
	var digests [][]byte
	for i, r := range records {
		if latest[r.ID] != i {
			continue
		}
		d := r.document()
		old, exists := known[r.ID]
		if exists && !d.Replaces(old.digest, old.modified) {
			n.Unchanged++
			continue
		}
		if exists {
			n.Revised++
		} else {
			n.Added++
		}
		changed = append(changed, r)
		digests = append(digests, d.Digest())
	}
	if len(changed) == 0 {
		return n, nil
	}

	documents, err := insertRevisions(ctx, tx, jobID, sourceID, changed, digests)
	if err != nil {
		return n, err
	}
	touched, mentioned, err := link(ctx, tx, changed, documents)
	if err != nil {
		return n, err
	}
	// A first load brings an archive, which is not news. NVD needs several runs
	// for it and keeps no end position until then.
	var loaded bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM fetch_run WHERE source_id=s.id AND state IN ('succeeded','partial'))
 AND (s.kind<>'nvd' OR s.position ? 'through') FROM source s WHERE s.id=$1`, sourceID).Scan(&loaded); err != nil {
		return n, err
	}
	if err = Summarize(ctx, tx, append(mentioned, touched...), loaded); err != nil || len(touched) == 0 {
		return n, err
	}
	_, err = platform.Enqueue(ctx, tx, platform.NewJob{Kind: "match", Payload: map[string]any{"vulnerabilities": touched}})
	return n, err
}

// Summarize renews what the lists show about vulnerabilities whose documents,
// or the trust in them, changed. Known sources can make them news of today.
func Summarize(ctx context.Context, tx pgx.Tx, vulnerabilities []int64, known bool) error {
	// The query compares each vulnerability with all rows of its call, and one
	// distribution advisory can name hundreds, so large calls take minutes.
	for part := range slices.Chunk(vulnerabilities, 300) {
		if _, err := tx.Exec(ctx, "SELECT summarize_vulnerabilities($1,$2)", part, known); err != nil {
			return err
		}
	}
	return nil
}

func insertRevisions(ctx context.Context, tx pgx.Tx, jobID, sourceID int64, changed []record, digests [][]byte) ([]int64, error) {
	documents, revisions := make([]int64, len(changed)), make([]int64, len(changed))
	batch := &pgx.Batch{}
	for i, r := range changed {
		batch.Queue(`INSERT INTO document(source_id,external_id,kind,search) VALUES($1,$2,$3,
  setweight(to_tsvector('english',$4),'A') || to_tsvector('english',$5))
  ON CONFLICT (source_id,external_id) DO UPDATE SET search=excluded.search RETURNING id`,
			sourceID, r.ID, r.Kind, segment(searchTitle(r)), segment(r.Body)).
			QueryRow(func(row pgx.Row) error { return row.Scan(&documents[i]) })
	}
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return nil, err
	}
	batch = &pgx.Batch{}
	for i, r := range changed {
		batch.Queue(`INSERT INTO document_revision(document_id,job_id,digest,title,body,url,published_at,modified_at,withdrawn,origins,raw)
  VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,coalesce($10::text[],'{}'),$11) RETURNING id`,
			documents[i], jobID, digests[i], r.Title, r.Body, r.URL, optional(r.Published), optional(r.Modified), r.Withdrawn, r.Origins, r.Raw).
			QueryRow(func(row pgx.Row) error { return row.Scan(&revisions[i]) })
	}
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return nil, err
	}
	batch = &pgx.Batch{}
	for i, r := range changed {
		batch.Queue("UPDATE document SET revision_id=$2 WHERE id=$1", documents[i], revisions[i])
		queueAffected(batch, revisions[i], r.Affected)
		if len(r.Scores) > 0 {
			batch.Queue(`INSERT INTO score_revision(revision_id,package_key,origin,cvss,vector,base)
   SELECT $1,nullif(key,''),origin,cvss,vector,base
   FROM jsonb_to_recordset($2) AS s(key text,origin text,cvss text,vector text,base numeric)`, revisions[i], r.Scores)
		}
	}
	return documents, tx.SendBatch(ctx, batch).Close()
}

func searchTitle(r record) string {
	parts := make([]string, 0, 2+len(r.Names)+len(r.Upstream))
	seen := make(map[string]bool, 2+len(r.Names)+len(r.Upstream))
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			parts = append(parts, s)
		}
	}
	add(r.ID)
	add(r.Title)
	for _, name := range r.Names {
		add(name)
	}
	for _, name := range r.Upstream {
		add(name)
	}
	return strings.Join(parts, " ")
}

func queueAffected(batch *pgx.Batch, revision int64, list []affected) {
	if len(list) > 0 {
		batch.Queue(`INSERT INTO affected_package(revision_id,package_key,name,release,otherwise,conditional,spans)
  SELECT $1,key,name,release,otherwise,conditional,coalesce(nullif(spans,'null'),'[]')
  FROM jsonb_to_recordset($2) AS a(key text,name text,release text,otherwise text,conditional boolean,spans jsonb)`, revision, list)
	}
}

func (r record) document() bundle.Document {
	return bundle.Document{ID: r.ID, Modified: r.Modified, Withdrawn: r.Withdrawn, Raw: r.Raw}
}

func optional(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// link connects documents to vulnerabilities. It returns every vulnerability
// whose evidence may have changed, and those that only news mentions. A record naming exactly one CVE lets its
// other names join that CVE. A record naming several CVEs proves no equality
// between them, so it is linked to each and its other names stay unassigned.
func link(ctx context.Context, tx pgx.Tx, records []record, documents []int64) (evidence, mentioned []int64, err error) {
	groups, related := make([][]string, len(records)), make([][]string, len(records))
	var names []string
	for i, r := range records {
		groups[i], related[i] = identities(r)
		names = append(append(names, groups[i]...), related[i]...)
	}
	ids, keys, moved := map[string]int64{}, map[int64]string{}, map[int64]int64{}
	rows, err := tx.Query(ctx, `SELECT key,id,key FROM vulnerability WHERE key=ANY($1) AND merged_into IS NULL
 UNION ALL SELECT a.alias,v.id,v.key FROM vulnerability_alias a JOIN vulnerability v ON v.id=a.vulnerability_id WHERE alias=ANY($1)`, names)
	if err != nil {
		return nil, nil, err
	}
	var name, key string
	var id int64
	if _, err = pgx.ForEachRow(rows, []any{&name, &id, &key}, func() error { ids[name], keys[id] = id, key; return nil }); err != nil {
		return nil, nil, err
	}
	find := func(name string) int64 {
		id := ids[name]
		for moved[id] != 0 {
			id = moved[id]
		}
		return id
	}
	ensure := func(name string) (int64, error) {
		id := find(name)
		if id == 0 {
			if err := tx.QueryRow(ctx, "INSERT INTO vulnerability(key) VALUES($1) RETURNING id", name).Scan(&id); err != nil {
				return 0, err
			}
			ids[name], keys[id] = id, name
		}
		return id, nil
	}
	aliases := map[string]bool{}
	for i := range records {
		if group := groups[i]; len(group) > 0 {
			// The first name is the CVE if there is one. Otherwise reuse any known name.
			lead := group[0]
			for _, other := range group {
				if !isCVE(lead) && find(lead) == 0 && find(other) != 0 {
					lead = other
				}
			}
			target, err := ensure(lead)
			if err != nil {
				return nil, nil, err
			}
			for _, name := range group {
				switch old := find(name); {
				case old == target:
				case old == 0:
					ids[name] = target
					aliases[name] = true
				case !isCVE(keys[old]):
					// A provisional name turned out to be this vulnerability.
					moved[old] = target
					aliases[keys[old]] = true
					ids[keys[old]] = old
				case !isCVE(keys[target]):
					moved[target] = old
					aliases[keys[target]] = true
					ids[keys[target]] = target
					target = old
				}
			}
		}
		for _, name := range related[i] {
			if _, err := ensure(name); err != nil {
				return nil, nil, err
			}
		}
	}

	touched, news := map[int64]bool{}, map[int64]bool{}
	var article bool
	rows, err = tx.Query(ctx, `SELECT DISTINCT v.vulnerability_id,d.kind='article' FROM document_vulnerability v JOIN document d ON d.id=v.document_id WHERE d.id=ANY($1)`, documents)
	if err != nil {
		return nil, nil, err
	}
	if _, err = pgx.ForEachRow(rows, []any{&id, &article}, func() error {
		if article {
			news[id] = true
		} else {
			touched[id] = true
		}
		return nil
	}); err != nil {
		return nil, nil, err
	}
	links := &pgx.Batch{}
	for old := range moved {
		target := find(keys[old])
		touched[old], touched[target] = true, true
		links.Queue(`INSERT INTO document_vulnerability(document_id,vulnerability_id)
  SELECT document_id,$2 FROM document_vulnerability WHERE vulnerability_id=$1 ON CONFLICT DO NOTHING`, old, target)
		links.Queue("DELETE FROM document_vulnerability WHERE vulnerability_id=$1", old)
		links.Queue("UPDATE vulnerability_alias SET vulnerability_id=$2 WHERE vulnerability_id=$1", old, target)
		links.Queue("UPDATE vulnerability SET merged_into=$2 WHERE id=$1 OR merged_into=$1", old, target)
	}
	for name := range aliases {
		links.Queue(`INSERT INTO vulnerability_alias(alias,vulnerability_id) VALUES($1,$2)
  ON CONFLICT (alias) DO UPDATE SET vulnerability_id=excluded.vulnerability_id`, name, find(name))
	}
	for i, r := range records {
		// Aliases may now resolve to the same id. Keep the first occurrence.
		linked := make([]int64, 0, len(groups[i])+len(related[i]))
		seen := make(map[int64]bool, cap(linked))
		target := touched
		if r.Kind == "article" {
			target = news
		}
		for _, names := range [][]string{groups[i], related[i]} {
			for _, name := range names {
				if id := find(name); !seen[id] {
					seen[id], target[id] = true, true
					linked = append(linked, id)
				}
			}
		}
		links.Queue("DELETE FROM document_vulnerability WHERE document_id=$1 AND vulnerability_id<>ALL($2)", documents[i], linked)
		links.Queue("INSERT INTO document_vulnerability(document_id,vulnerability_id) SELECT $1,unnest($2::bigint[]) ON CONFLICT DO NOTHING", documents[i], linked)
	}
	for id := range touched {
		delete(news, id)
	}
	evidence, mentioned = slices.Sorted(maps.Keys(touched)), slices.Collect(maps.Keys(news))
	// Lock in id order before changing anything, as matching does. Names merged
	// earlier may have to follow to a new target.
	if _, err = tx.Exec(ctx, "SELECT FROM vulnerability WHERE id=ANY($1) OR id=ANY($2) OR merged_into=ANY($1) ORDER BY id FOR NO KEY UPDATE", evidence, mentioned); err != nil {
		return nil, nil, err
	}
	if _, err = tx.Exec(ctx, "UPDATE vulnerability SET version=version+1 WHERE id=ANY($1)", evidence); err != nil {
		return nil, nil, err
	}
	return evidence, mentioned, tx.SendBatch(ctx, links).Close()
}

// identities separates names of one vulnerability from vulnerabilities that a
// document merely covers, such as the CVEs behind a distribution advisory.
func identities(r record) (same, related []string) {
	// A single identifier needs neither classification nor deduplication.
	if len(r.Names) == 1 && len(r.Upstream) == 0 && len(r.Mentions) == 0 {
		if name := r.Names[0]; name != "" && len(name) <= 200 {
			return []string{name}, nil
		}
		return nil, nil
	}
	var others []string
	cves := make([]string, 0, len(r.Names))
	seen := make(map[string]bool, len(r.Names)+len(r.Upstream)+len(r.Mentions))
	for _, name := range r.Names {
		if name == "" || len(name) > 200 || seen[name] {
			continue
		}
		seen[name] = true
		if isCVE(name) {
			cves = append(cves, name)
		} else {
			others = append(others, name)
		}
	}
	for _, names := range [][]string{r.Upstream, r.Mentions} {
		for _, name := range names {
			if !seen[name] && isCVE(name) {
				seen[name] = true
				related = append(related, name)
			}
		}
	}
	switch {
	case len(cves) == 1:
		return append(cves, others...), related
	case len(cves) > 1:
		return nil, append(cves, related...)
	case len(related) > 0:
		return nil, related
	}
	return others, nil
}

func compactJSON(raw json.RawMessage) []byte {
	var out bytes.Buffer
	if json.Compact(&out, raw) != nil {
		return raw
	}
	return out.Bytes()
}
