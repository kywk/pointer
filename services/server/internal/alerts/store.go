package alerts

import (
	"context"
	"errors"
	"log"
	"maps"
	"os"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pointer/server/internal/platform"
)

// Change names what new evidence concerns. With vulnerabilities, every build of
// the services counts. Otherwise it concerns the deployed builds, those that an
// open alert follows and the given ones.
type Change struct {
	Services, Vulnerabilities, Builds []int64
	DemotedEnvironment                int64
}

// Reconcile belongs at the end of the transaction that changes a judgement, a
// deployment or a retirement. Alerts and their notices then commit with it.
// The lock on the services orders concurrent changes, and the later one reads
// what the earlier one committed.
func Reconcile(ctx context.Context, tx pgx.Tx, change Change) error {
	if len(change.Services) == 0 {
		return nil
	}
	// Work that began before a service was disabled must not open alerts for it.
	active, err := collect(ctx, tx, func(r pgx.Rows, id *int64) error { return r.Scan(id) },
		"SELECT id FROM service WHERE id=ANY($1) AND disabled_at IS NULL ORDER BY id FOR NO KEY UPDATE", change.Services)
	if err != nil || len(active) == 0 {
		return err
	}
	change.Services = active
	// An alert follows its vulnerability when two names turn out to be one.
	if _, err := tx.Exec(ctx, `UPDATE alert a SET vulnerability_id=v.merged_into FROM vulnerability v
 WHERE a.service_id=ANY($1) AND v.id=a.vulnerability_id AND v.merged_into IS NOT NULL AND NOT EXISTS(SELECT FROM alert o JOIN vulnerability w ON w.id=o.vulnerability_id
  WHERE o.id<>a.id AND o.closed_at IS NULL AND a.closed_at IS NULL AND coalesce(w.merged_into,w.id)=v.merged_into
  AND (o.environment_id=a.environment_id OR o.build_id=a.build_id) AND (w.merged_into IS NULL OR o.id<a.id))`, change.Services); err != nil {
		return err
	}
	// Take alert locks after the service locks, in the same order as manual changes.
	if _, err = tx.Exec(ctx, `SELECT id FROM alert WHERE service_id=ANY($1) AND environment_id IS NOT NULL AND closed_at IS NULL
 AND ($2::bigint[] IS NULL OR vulnerability_id=ANY($2)) ORDER BY id FOR NO KEY UPDATE`, active, change.Vulnerabilities); err != nil {
		return err
	}
	f, err := load(ctx, tx, change)
	if err != nil {
		return err
	}
	// Only the transition requires review. Later reports must respect manual work.
	if change.DemotedEnvironment != 0 {
		for _, a := range f.alerts {
			if a.active() && a.Environment != nil && *a.Environment == change.DemotedEnvironment {
				a.log("environment_demoted", review, nil)
			}
		}
	}
	changed, refreshed := f.evaluate()
	if err = save(ctx, tx, changed, refreshed); err != nil {
		return err
	}
	return captureHits(ctx, tx, change)
}

func lock(ctx context.Context, tx pgx.Tx, services []int64) error {
	_, err := tx.Exec(ctx, "SELECT FROM service WHERE id=ANY($1) ORDER BY id FOR NO KEY UPDATE", services)
	return err
}

func collect[T any](ctx context.Context, tx pgx.Tx, scan func(pgx.Rows, *T) error, query string, args ...any) ([]T, error) {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(pgx.CollectableRow) (item T, err error) { return item, scan(rows, &item) })
}

func load(ctx context.Context, tx pgx.Tx, change Change) (*facts, error) {
	f := &facts{automatic: os.Getenv("AUTO_REMEDIATION") == "true", hits: map[key]hit{}, builds: map[int64]build{}, places: map[int64]*place{}}
	type running struct {
		place
		deployed
		name  *string
		build *int64
		gap   *string
		count *int
	}
	versions, err := collect(ctx, tx, func(r pgx.Rows, v *running) error {
		return r.Scan(&v.ID, &v.Service, &v.Production, &v.State, &v.CompleteAt, &v.name, &v.build, &v.count, &v.gap,
			&v.Report, &v.DeployedAt, &v.Modern, &v.Artifact, &v.Coordinates, &v.Snapshot)
	}, `SELECT e.id,e.service_id,e.production,e.state,e.complete_at,d.build_name,b.id,d.instances,
 CASE WHEN d.build_name IS NULL THEN NULL WHEN b.revision_id IS NULL THEN 'no_inventory' WHEN (b.artifact_type,b.artifact_digest)<>(d.artifact_type,d.artifact_digest) THEN 'digest_mismatch'
 WHEN b.artifact_digest IS NULL AND (d.artifact_digest IS NOT NULL OR r.source='cd') THEN 'digest_unverified' END,
 coalesce(d.report_id,0),d.deployed_at,d.deployed_at IS NOT NULL OR coalesce(d.artifact_type<>'image',false) OR coalesce(b.artifact_type<>'image',false),
 b.artifact_digest IS NOT NULL AND d.artifact_digest IS NOT NULL,
 b.repo_url IS NOT NULL AND b.commit_sha IS NOT NULL AND b.branch IS NOT NULL AND b.version<>'',
 coalesce(r.complete AND r.observed_at=e.complete_at AND d.status='running',false)
 FROM environment e LEFT JOIN deployed_version d ON d.environment_id=e.id LEFT JOIN build b ON b.service_id=e.service_id AND b.name=d.build_name
 LEFT JOIN deployment_report r ON r.id=d.report_id
 WHERE e.service_id=ANY($1) ORDER BY e.id,d.build_name`, change.Services)
	if err != nil {
		return nil, err
	}
	relevant := map[int64]bool{}
	for _, id := range change.Builds {
		relevant[id] = true
	}
	for _, v := range versions {
		p := f.places[v.ID]
		if p == nil {
			p = &v.place
			f.places[v.ID] = p
		}
		if v.name == nil {
			continue
		}
		d := v.deployed
		d.Name, d.Build, d.Count = *v.name, v.build, v.count
		if v.gap != nil {
			d.Gap = *v.gap
		}
		if v.build != nil {
			relevant[*v.build] = true
		}
		p.Versions = append(p.Versions, d)
	}
	f.alerts, err = collect(ctx, tx, func(r pgx.Rows, a **alert) error {
		x := &alert{Versions: map[int64]string{}, storedAssessments: map[int64]*int64{}}
		*a = x
		return r.Scan(&x.ID, &x.Service, &x.Vulnerability, &x.Environment, &x.Build, &x.State, &x.Standing, &x.Urgency, &x.Score, &x.KEV, &x.Categories, &x.Scope, &x.activeRecord, &x.hasHistory)
	}, `SELECT id,service_id,vulnerability_id,environment_id,build_id,state,standing,urgency,score::float8,kev,categories,
 CASE WHEN state='accepted' THEN (SELECT builds FROM risk_request WHERE alert_id=a.id AND decision='approved' ORDER BY id DESC LIMIT 1) END,
 coalesce((SELECT id FROM alert_remediation WHERE alert_id=a.id AND invalidated_at IS NULL),0),
 EXISTS(SELECT FROM alert_remediation WHERE alert_id=a.id)
 FROM alert a WHERE service_id=ANY($1) AND ($2::bigint[] IS NULL OR vulnerability_id=ANY($2)) ORDER BY id`, change.Services, change.Vulnerabilities)
	if err != nil {
		return nil, err
	}
	known := map[int64]*alert{}
	ids := []int64{}
	for _, a := range f.alerts {
		known[a.ID] = a
		ids = append(ids, a.ID)
	}
	type covers struct {
		alert, build int64
		state        string
		assessment   *int64
	}
	list, err := collect(ctx, tx, func(r pgx.Rows, c *covers) error { return r.Scan(&c.alert, &c.build, &c.state, &c.assessment) },
		"SELECT alert_id,build_id,state,assessment_id FROM alert_version WHERE alert_id=ANY($1)", ids)
	if err != nil {
		return nil, err
	}
	for _, c := range list {
		known[c.alert].Versions[c.build] = c.state
		known[c.alert].storedAssessments[c.build] = c.assessment
		if known[c.alert].active() {
			relevant[c.build] = true
		}
	}
	var only []int64
	if change.Vulnerabilities == nil {
		only = slices.AppendSeq([]int64{}, maps.Keys(relevant))
	}
	type judged struct {
		key
		hit
	}
	const activeConfirmed = `a.verdict='confirmed' AND NOT (coalesce(cu.review_conclusion,'')='not_used' AND coalesce(cu.review_action,'')='exclude')`
	hits, err := collect(ctx, tx, func(r pgx.Rows, h *judged) error {
		return r.Scan(&h.build, &h.vulnerability, &h.Confirmed, &h.Suspected, &h.Undetermined, &h.Score, &h.KEV, &h.Assessment, &h.Categories, &h.Downgraded, &h.CodeExcluded)
	}, `SELECT b.id,a.vulnerability_id,
 bool_or(`+activeConfirmed+`) AS confirmed,
 bool_or(a.verdict='suspected'),
 bool_or(a.verdict='undetermined'),
 (CASE WHEN bool_or(`+activeConfirmed+`) THEN max(a.score) FILTER (WHERE `+activeConfirmed+`) ELSE max(a.score) FILTER (WHERE a.verdict='suspected') END)::float8,
 bool_or(a.kev AND (`+activeConfirmed+` OR a.verdict='suspected')),
 min(a.id) FILTER (WHERE `+activeConfirmed+`),
 coalesce(array_agg(DISTINCT a.category) FILTER (WHERE `+activeConfirmed+`),'{}'),
 coalesce(bool_and(coalesce(cu.review_conclusion,'')='not_used' AND coalesce(cu.review_action,'')='downgrade') FILTER (WHERE `+activeConfirmed+`),false),
 bool_or(a.verdict='confirmed' AND coalesce(cu.review_conclusion,'')='not_used' AND coalesce(cu.review_action,'')='exclude')
 FROM build b JOIN assessment a ON a.revision_id=b.revision_id AND a.superseded_at IS NULL
 LEFT JOIN code_usage_assessment cu ON cu.assessment_id=a.id AND cu.superseded_at IS NULL
 WHERE b.service_id=ANY($1) AND a.vulnerability_id IS NOT NULL AND ($2::bigint[] IS NULL OR a.vulnerability_id=ANY($2)) AND ($3::bigint[] IS NULL OR b.id=ANY($3))
 GROUP BY 1,2`, change.Services, change.Vulnerabilities, only)
	if err != nil {
		return nil, err
	}
	for _, h := range hits {
		f.hits[h.key] = h.hit
		relevant[h.build] = true
	}
	builds, err := collect(ctx, tx, func(r pgx.Rows, b *build) error {
		return r.Scan(&b.ID, &b.Service, &b.Name, &b.Exempt, &b.Retired, &b.Matched, &b.Missing)
	}, `SELECT b.id,b.service_id,b.name,b.historical AND b.retired_at IS NOT NULL,b.retired_at IS NOT NULL,r.matched_at IS NOT NULL,missing_classes(b.revision_id)
 FROM build b LEFT JOIN sbom_revision r ON r.id=b.revision_id WHERE b.id=ANY($1)`, slices.AppendSeq([]int64{}, maps.Keys(relevant)))
	for _, b := range builds {
		f.builds[b.ID] = b
	}
	if err != nil {
		return nil, err
	}
	return f, f.loadRemediation(ctx, tx)
}

// save writes new alerts first, since a build warning may refer to the
// production alert that takes over.
func save(ctx context.Context, tx pgx.Tx, changed, refreshed []*alert) error {
	batch, fresh := &pgx.Batch{}, map[*alert]bool{}
	for _, a := range changed {
		if a.ID != 0 {
			continue
		}
		fresh[a] = true
		batch.Queue(`INSERT INTO alert(service_id,vulnerability_id,environment_id,build_id,urgency,score,kev,categories,predecessor_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`, a.Service, a.Vulnerability, a.Environment, a.Build, a.Urgency, a.Score, a.KEV, a.Categories, a.Predecessor).
			QueryRow(func(row pgx.Row) error { return row.Scan(&a.ID) })
	}
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return err
	}
	batch = &pgx.Batch{}
	for _, a := range changed {
		if !fresh[a] {
			var successor *int64
			if a.successor != nil {
				successor = &a.successor.ID
			}
			batch.Queue(`UPDATE alert SET state=$2,standing=$3,urgency=$4,score=$5,kev=$6,categories=$7,successor_id=$8,version=version+1,
 waiting_since=CASE WHEN $2='open' THEN waiting_since END,accepted_until=CASE WHEN $2='accepted' THEN accepted_until END,
 closed_at=CASE WHEN $2='promoted' THEN now() END WHERE id=$1`, a.ID, a.State, a.Standing, a.Urgency, a.Score, a.KEV, a.Categories, successor)
		}
		if a.newPeriod {
			batch.Queue("UPDATE alert_version SET in_period=false,hit_ids=NULL,last_seen=NULL WHERE alert_id=$1", a.ID)
		}
		queueRemediation(batch, a)
		for _, id := range slices.Sorted(maps.Keys(a.Versions)) {
			batch.Queue(`INSERT INTO alert_version(alert_id,build_id,state,assessment_id) VALUES($1,$2,$3,$4)
 ON CONFLICT(alert_id,build_id) DO UPDATE SET state=excluded.state,assessment_id=coalesce(excluded.assessment_id,alert_version.assessment_id),
  changed_at=CASE WHEN alert_version.state<>excluded.state THEN now() ELSE alert_version.changed_at END`, a.ID, id, a.Versions[id], a.assessments[id])
		}
		for _, e := range a.events {
			if e.Detail == nil {
				e.Detail = map[string]any{}
			}
			batch.Queue(`INSERT INTO alert_activity(alert_id,action,from_state,to_state,detail) VALUES($1,$2,nullif($3,''),nullif($4,''),$5)`, a.ID, e.Action, e.From, e.To, e.Detail)
		}
		if a.notice != "" {
			batch.Queue("INSERT INTO notice(alert_id,event,urgency,score,kev) VALUES($1,$2,$3,$4,$5)", a.ID, a.notice, a.Urgency, a.Score, a.KEV)
		}
		// A request that no longer fits must be made again.
		if !slices.Contains(requestable, a.State) {
			batch.Queue("UPDATE risk_request SET decision='withdrawn',decided_at=now() WHERE alert_id=$1 AND decision IS NULL", a.ID)
		}
	}
	for _, a := range refreshed {
		for _, id := range slices.Sorted(maps.Keys(a.refreshed)) {
			batch.Queue("UPDATE alert_version SET assessment_id=$3 WHERE alert_id=$1 AND build_id=$2", a.ID, id, a.refreshed[id])
		}
	}
	return tx.SendBatch(ctx, batch).Close()
}

// Schedule reopens accepted risks at the end of their term.
func Schedule(ctx context.Context, db *pgxpool.Pool) {
	for ctx.Err() == nil {
		if platform.Ready(ctx, db) {
			for {
				done, err := Expire(ctx, db)
				if err != nil && ctx.Err() == nil {
					log.Print("risk term check unavailable")
				}
				if err != nil || done {
					break
				}
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
}

// Expire ends one overdue acceptance and reports whether none was left. A risk
// that the evidence no longer shows only needs the final check.
func Expire(ctx context.Context, db *pgxpool.Pool) (done bool, err error) {
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		var id, service int64
		err := tx.QueryRow(ctx, "SELECT id,service_id FROM alert WHERE state='accepted' AND accepted_until<=now() ORDER BY accepted_until LIMIT 1").Scan(&id, &service)
		if errors.Is(err, pgx.ErrNoRows) {
			done = true
			return nil
		}
		if err != nil {
			return err
		}
		if err = lock(ctx, tx, []int64{service}); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `WITH a AS (UPDATE alert SET state=CASE WHEN standing='cleared' THEN 'fixed' ELSE 'open' END,version=version+1,accepted_until=NULL,
  waiting_since=CASE WHEN standing<>'cleared' THEN now() END WHERE id=$1 AND state='accepted' AND accepted_until<=now() RETURNING id,state,urgency,score,kev),
 n AS (INSERT INTO notice(alert_id,event,urgency,score,kev) SELECT id,'expired',urgency,score,kev FROM a WHERE state='open')
 INSERT INTO alert_activity(alert_id,action,from_state,to_state) SELECT id,'expired','accepted',state FROM a`, id)
		return err
	})
	return done, err
}
