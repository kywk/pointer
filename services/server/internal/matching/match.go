package matching

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/alerts"
	"pointer/server/internal/intelligence"
	"pointer/server/internal/platform"
)

// batchSize bounds the vulnerabilities that one transaction locks and judges.
const batchSize = 200

// task is the payload of a match job. After is where a repeated run continues.
type task struct {
	Vulnerabilities []int64 `json:"vulnerabilities,omitempty"`
	Source          int64   `json:"source,omitempty"`
	Revision        int64   `json:"revision,omitempty"`
	After           int64   `json:"after,omitempty"`
	Result          tally   `json:"result,omitzero"`
}

type tally struct {
	Added  int `json:"added"`
	Closed int `json:"closed"`
}

// Match judges the vulnerabilities that a changed advisory, a reviewed source
// or a new inventory touches. Every batch reads the present facts after it
// locked its vulnerabilities, so a delayed job cannot restore an old result.
func Match(ctx context.Context, job *platform.Job) (any, error) {
	var t task
	if err := json.Unmarshal(job.Payload, &t); err != nil {
		return nil, platform.Failure{Code: "internal", Permanent: true}
	}
	if t.Revision != 0 && t.After == 0 {
		if err := job.Write(ctx, func(tx pgx.Tx) error { return gaps(ctx, tx, job.ID, t.Revision, &t.Result) }); err != nil {
			return nil, err
		}
	}
	for {
		ids, err := t.next(ctx, job)
		if err != nil {
			return nil, err
		}
		if len(ids) == 0 {
			if t.Revision == 0 {
				return t.Result, nil
			}
			return t.Result, job.Write(ctx, func(tx pgx.Tx) error { return compared(ctx, tx, t.Revision) })
		}
		step := t
		step.After = ids[len(ids)-1]
		err = job.Advance(ctx, &step, func(tx pgx.Tx) error {
			if err := judgeBatch(ctx, tx, job.ID, ids, t.Revision, &step.Result); err != nil {
				return err
			}
			if t.Source != 0 {
				return intelligence.Summarize(ctx, tx, ids, false)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		t = step
	}
}

// Only current documents of reviewed sources count as evidence.
const trusted = ` JOIN document d ON d.id=l.document_id AND d.kind<>'article' JOIN document_revision r ON r.id=d.revision_id AND NOT r.withdrawn
 JOIN source s ON s.id=d.source_id AND s.trust IN ('A','B') `

func (t *task) next(ctx context.Context, job *platform.Job) ([]int64, error) {
	query, args := "", []any{t.After, batchSize}
	switch {
	case t.Revision != 0:
		args = append(args, t.Revision)
		query = `SELECT DISTINCT l.vulnerability_id AS id FROM (
   SELECT a.revision_id FROM component_occurrence c JOIN affected_package a ON a.package_key=c.package_key WHERE c.revision_id=$3
   UNION SELECT a.revision_id FROM component_occurrence c JOIN affected_package a ON a.package_key=c.product_key WHERE c.revision_id=$3
   UNION SELECT a.revision_id FROM component_occurrence c JOIN affected_package a ON a.name=lower(c.name)
    WHERE c.revision_id=$3 AND c.package_key IS NULL AND c.product_key IS NULL) a
  JOIN document d ON d.revision_id=a.revision_id JOIN document_vulnerability l ON l.document_id=d.id
  UNION SELECT vulnerability_id FROM assessment WHERE revision_id=$3 AND superseded_at IS NULL AND vulnerability_id IS NOT NULL`
	case t.Source != 0:
		args = append(args, t.Source)
		query = `SELECT DISTINCT l.vulnerability_id AS id FROM document_vulnerability l JOIN document d ON d.id=l.document_id WHERE d.source_id=$3`
	default:
		args = append(args, t.Vulnerabilities)
		// The names of a merged vulnerability lead to the one that remains.
		query = `SELECT unnest($3::bigint[]) AS id UNION SELECT merged_into FROM vulnerability WHERE id=ANY($3) AND merged_into IS NOT NULL`
	}
	rows, err := job.DB.Query(ctx, "SELECT id FROM ("+query+") v WHERE id>$1 ORDER BY id LIMIT $2", args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

type pair struct{ component, vulnerability int64 }

type current struct {
	id     int64
	digest []byte
}

func judgeBatch(ctx context.Context, tx pgx.Tx, job int64, ids []int64, revision int64, n *tally) error {
	if _, err := tx.Exec(ctx, "SELECT FROM vulnerability WHERE id=ANY($1) ORDER BY id FOR NO KEY UPDATE", ids); err != nil {
		return err
	}
	f, err := gather(ctx, tx, ids, revision)
	if err != nil {
		return err
	}
	batch, services := &pgx.Batch{}, map[int64]bool{}
	for _, p := range f.pairs {
		c := f.components[p.component]
		var statements []statement
		for _, s := range f.statements[p.vulnerability] {
			if s.Key == c.Package || s.Key == c.Product || c.Package == "" && c.Product == "" {
				statements = append(statements, s)
			}
		}
		j, ok := judge(c, statements, f.scores[p.vulnerability], f.kev[p.vulnerability], func(basis []byte) (int64, string) {
			r := f.reviews[scope{p.vulnerability, c.Service, c.Identity, string(basis)}]
			return r.id, r.conclusion
		})
		old, exists := f.current[p]
		if exists && ok && bytes.Equal(old.digest, j.Digest) {
			continue
		}
		services[c.Service] = true
		if exists {
			reason := "replaced"
			if !ok {
				reason = "no_longer_stated"
			}
			batch.Queue("UPDATE assessment SET superseded_at=now(),closed_reason=$2 WHERE id=$1", old.id, reason)
			n.Closed++
		}
		if ok {
			batch.Queue(`INSERT INTO assessment(revision_id,component_id,category,vulnerability_id,verdict,reason,disputed,urgency,score,kev,evidence,digest,basis,rule_version,job_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`, c.Revision, c.ID, c.Category, p.vulnerability, j.Verdict, j.Reason, j.Disputed,
				j.Urgency, j.Score, j.KEV, j.Evidence, j.Digest, j.Basis, ruleVersion, job)
			n.Added++
		}
	}
	if err = tx.SendBatch(ctx, batch).Close(); err != nil {
		return err
	}
	return alerts.Reconcile(ctx, tx, alerts.Change{Services: slices.Collect(maps.Keys(services)), Vulnerabilities: ids})
}

// compared marks an inventory as judged against every advisory. Only now does
// a missing judgement show that its build no longer contains a component.
func compared(ctx context.Context, tx pgx.Tx, revision int64) error {
	var service, build int64
	err := tx.QueryRow(ctx, `UPDATE sbom_revision r SET matched_at=now() FROM build b JOIN service s ON s.id=b.service_id AND s.disabled_at IS NULL WHERE r.id=$1 AND b.id=r.build_id
 RETURNING b.service_id,b.id`, revision).Scan(&service, &build)
	if errors.Is(err, pgx.ErrNoRows) {
		// Retention removed the inventory while its comparison was still due, or
		// the service was disabled and is compared again when it returns.
		return nil
	}
	if err != nil {
		return err
	}
	return alerts.Reconcile(ctx, tx, alerts.Change{Services: []int64{service}, Builds: []int64{build}})
}

type scope struct {
	vulnerability, service int64
	identity, basis        string
}

type review struct {
	id         int64
	conclusion string
}

// facts holds everything that the judgements of one batch depend on.
type facts struct {
	pairs      []pair
	components map[int64]component
	statements map[int64][]statement
	scores     map[int64][]score
	kev        map[int64][]int64
	reviews    map[scope]review
	current    map[pair]current
}

// gather finds the components of effective inventories that any trusted
// advisory names, and those with an existing judgement that may have to close.
func gather(ctx context.Context, tx pgx.Tx, ids []int64, revision int64) (*facts, error) {
	f := &facts{components: map[int64]component{}, statements: map[int64][]statement{}, scores: map[int64][]score{},
		kev: map[int64][]int64{}, reviews: map[scope]review{}, current: map[pair]current{}}
	err := f.collectCandidates(ctx, tx, ids, revision)
	if err != nil || len(f.pairs) == 0 {
		return f, err
	}
	keys := make([]string, 0, 2*len(f.components))
	var names []string
	components := make([]int64, 0, len(f.components))
	for id, c := range f.components {
		components = append(components, id)
		keys = append(keys, c.Package, c.Product)
		if c.Package == "" && c.Product == "" {
			names = append(names, c.Name)
		}
	}
	slices.Sort(keys)
	var id int64
	var s statement
	err = each(ctx, tx, `SELECT l.vulnerability_id,d.id,r.id,s.trust,r.url,r.origins,a.package_key,a.name,a.release,a.otherwise,a.conditional,a.spans
 FROM document_vulnerability l`+trusted+`JOIN affected_package a ON a.revision_id=r.id
 WHERE l.vulnerability_id=ANY($1) AND (a.package_key=ANY($2) OR a.name IN (SELECT lower(unnest($3::text[])))) ORDER BY a.id`,
		[]any{ids, slices.Compact(keys), names},
		[]any{&id, &s.Document, &s.Revision, &s.Trust, &s.URL, &s.Origins, &s.Key, &s.Name, &s.Release, &s.Otherwise, &s.Conditional, &s.Spans},
		func() { f.statements[id] = append(f.statements[id], s); s = statement{} })
	if err != nil {
		return nil, err
	}
	var v score
	err = each(ctx, tx, `SELECT l.vulnerability_id,d.id,r.id,v.id,coalesce(v.package_key,''),v.cvss,v.origin,v.base::float8,
  EXISTS(SELECT FROM affected_package WHERE revision_id=r.id AND package_key NOT LIKE 'cpe/%')
 FROM document_vulnerability l`+trusted+`JOIN score_revision v ON v.revision_id=r.id WHERE l.vulnerability_id=ANY($1) ORDER BY v.id`, []any{ids},
		[]any{&id, &v.Document, &v.Revision, &v.ID, &v.Key, &v.CVSS, &v.Origin, &v.Base, &v.Packages}, func() { f.scores[id] = append(f.scores[id], v) })
	if err != nil {
		return nil, err
	}
	var document int64
	err = each(ctx, tx, "SELECT l.vulnerability_id,d.id FROM document_vulnerability l"+trusted+"WHERE d.kind='kev' AND l.vulnerability_id=ANY($1) ORDER BY d.id",
		[]any{ids}, []any{&id, &document}, func() { f.kev[id] = append(f.kev[id], document) })
	if err != nil {
		return nil, err
	}
	// The latest review of the same question replaces earlier ones. A review of
	// a merged vulnerability keeps its name and answers for the one that remains.
	var where scope
	var basis []byte
	var r review
	err = each(ctx, tx, `SELECT coalesce(v.merged_into,v.id),w.service_id,w.identity,w.id,w.basis,w.conclusion
 FROM vulnerability v JOIN assessment_review w ON w.vulnerability_id=v.id WHERE v.id=ANY($1) OR v.merged_into=ANY($1) ORDER BY w.id`,
		[]any{ids}, []any{&where.vulnerability, &where.service, &where.identity, &r.id, &basis, &r.conclusion},
		func() { where.basis = string(basis); f.reviews[where] = r })
	if err != nil {
		return nil, err
	}
	var p pair
	var old current
	err = each(ctx, tx, `SELECT component_id,vulnerability_id,id,digest FROM assessment
 WHERE vulnerability_id=ANY($1) AND component_id=ANY($2) AND superseded_at IS NULL`, []any{ids, components},
		[]any{&p.component, &p.vulnerability, &old.id, &old.digest}, func() { f.current[p] = old; old = current{} })
	return f, err
}

func (f *facts) collectCandidates(ctx context.Context, tx pgx.Tx, ids []int64, revision int64) error {
	var p pair
	var c component
	// An inventory import only needs its own candidates. Restrict all branches
	// before UNION deduplicates them, even for packages shared by many builds.
	// Keep advisory jobs unfiltered so they can use the global package indexes.
	args := []any{ids}
	scopeSQL := ""
	if revision != 0 {
		scopeSQL = " AND revision_id=$2"
		args = append(args, revision)
	}
	return each(ctx, tx, `WITH candidates AS NOT MATERIALIZED (
  SELECT * FROM component_occurrence WHERE true`+scopeSQL+`
 ), named AS MATERIALIZED (
  SELECT DISTINCT l.vulnerability_id,a.package_key,a.name FROM document_vulnerability l`+trusted+`JOIN affected_package a ON a.revision_id=r.id WHERE l.vulnerability_id=ANY($1)
 ), found AS (
  SELECT n.vulnerability_id,c.id FROM named n JOIN candidates c ON c.package_key=n.package_key
  UNION SELECT n.vulnerability_id,c.id FROM named n JOIN candidates c ON c.product_key=n.package_key
  UNION SELECT n.vulnerability_id,c.id FROM named n JOIN candidates c ON lower(c.name)=n.name AND c.package_key IS NULL AND c.product_key IS NULL
  UNION SELECT vulnerability_id,component_id FROM assessment WHERE vulnerability_id=ANY($1) AND superseded_at IS NULL`+scopeSQL+`
 ) SELECT f.vulnerability_id,c.id,c.revision_id,b.service_id,c.category,c.kind,c.name,c.identity,coalesce(c.package_key,''),coalesce(c.product_key,''),c.release,c.match_version
 FROM found f JOIN candidates c ON c.id=f.id JOIN build b ON b.revision_id=c.revision_id
 JOIN service s ON s.id=b.service_id AND s.disabled_at IS NULL ORDER BY f.vulnerability_id,c.id`, args,
		[]any{&p.vulnerability, &c.ID, &c.Revision, &c.Service, &c.Category, &c.Kind, &c.Name, &c.Identity, &c.Package, &c.Product, &c.Release, &c.Version},
		func() { p.component = c.ID; f.pairs = append(f.pairs, p); f.components[c.ID] = c })
}

func each(ctx context.Context, tx pgx.Tx, query string, args, into []any, fn func()) error {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return err
	}
	_, err = pgx.ForEachRow(rows, into, func() error { fn(); return nil })
	return err
}

// gaps records what an inventory left out. A class that the file does not list
// and a component without any identity cannot be judged, which is not safety.
func gaps(ctx context.Context, tx pgx.Tx, job, revision int64, n *tally) error {
	rows, err := tx.Query(ctx, `INSERT INTO assessment(revision_id,component_id,category,verdict,reason,digest,basis,rule_version,job_id)
 SELECT $1,g.component_id,g.category,'undetermined',g.reason,sha256(convert_to(g.reason,'UTF8')),sha256(convert_to(g.reason,'UTF8')),$2,$3 FROM (
  SELECT id AS component_id,category,'missing_identity' AS reason FROM component_occurrence
  WHERE revision_id=$1 AND package_key IS NULL AND product_key IS NULL AND category<>'subject' AND kind NOT IN ('file','data','cryptographic-asset')
  UNION ALL SELECT NULL,c->>'category',(SELECT g->>'code' FROM jsonb_array_elements(c->'gaps') g WHERE g->>'code' IN ('not_listed','no_dependency_graph'))
  FROM sbom_revision,jsonb_array_elements(coverage) c WHERE id=$1 AND c->>'state'='unknown') g
 WHERE EXISTS(SELECT FROM build WHERE revision_id=$1)
 ON CONFLICT DO NOTHING RETURNING id`, revision, ruleVersion, job)
	if err != nil {
		return err
	}
	added, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	n.Added += len(added)
	return err
}
