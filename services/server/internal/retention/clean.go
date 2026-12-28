// Package retention removes what is older than the limits of the company. Data
// that a deployment, an open alert or a hold still needs stays.
package retention

import (
	"context"
	"log"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pointer/server/internal/platform"
)

// Removed counts what one run took away, and Kept the inventories that are old
// enough but still needed, by reason.
type Removed struct {
	Inventories   int64            `json:"inventories"`
	Texts         int64            `json:"texts"`
	Articles      int64            `json:"articles"`
	Digests       int64            `json:"digests"`
	Alerts        int64            `json:"alerts"`
	Notifications int64            `json:"notifications"`
	Audit         int64            `json:"audit"`
	Runs          int64            `json:"runs"`
	Kept          map[string]int64 `json:"kept"`
}

// Schedule starts one run a day.
func Schedule(ctx context.Context, db *pgxpool.Pool) {
	for ctx.Err() == nil {
		if platform.Ready(ctx, db) {
			if err := plan(ctx, db); err != nil && ctx.Err() == nil {
				log.Print("retention planning unavailable")
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Minute):
		}
	}
}

func plan(ctx context.Context, db *pgxpool.Pool) error {
	_, err := db.Exec(ctx, `WITH due AS (UPDATE retention_setting SET next_run=now()+interval '1 day' WHERE next_run<=now() RETURNING id)
 INSERT INTO job(kind) SELECT 'retention.clean' FROM due ON CONFLICT DO NOTHING`)
	return err
}

// batch bounds one transaction, so that a large backlog holds up nobody.
const batch = 500

// Clean removes everything that is due. Each step commits by itself, and a run
// that starts again goes on with the rest.
func Clean(ctx context.Context, j *platform.Job) (any, error) {
	done := Removed{Kept: map[string]int64{}}
	if err := inventories(ctx, j, &done); err != nil {
		return nil, err
	}
	for _, s := range steps {
		for {
			var n int64
			if err := j.Write(ctx, func(tx pgx.Tx) error { return tx.QueryRow(ctx, s.sql, batch).Scan(&n) }); err != nil {
				return nil, err
			}
			*s.count(&done) += n
			if n < batch {
				break
			}
		}
	}
	return done, nil
}

const oldInventories = `FROM sbom_revision r JOIN build b ON b.id=r.build_id WHERE r.created_at<now()-(SELECT inventories FROM retention_setting)*interval '1 day'`

func inventories(ctx context.Context, j *platform.Job, done *Removed) error {
	rows, err := j.DB.Query(ctx, `SELECT r.id,b.id,b.service_id,build_needed(b.id) `+oldInventories+` ORDER BY r.id`)
	if err != nil {
		return err
	}
	type revision struct {
		ID, Build, Service int64
		Needed             *string
	}
	old, err := pgx.CollectRows(rows, pgx.RowToStructByPos[revision])
	if err != nil {
		return err
	}
	for _, r := range old {
		if r.Needed != nil {
			done.Kept[*r.Needed]++
			continue
		}
		if err = j.Write(ctx, func(tx pgx.Tx) error {
			// Whatever starts to need a build locks one of these before.
			for _, sql := range []string{"SELECT FROM service WHERE id=$1 FOR UPDATE", "SELECT FROM environment WHERE service_id=$1 ORDER BY id FOR UPDATE", "SELECT FROM build WHERE service_id=$1 ORDER BY id FOR UPDATE"} {
				if _, err := tx.Exec(ctx, sql, r.Service); err != nil {
					return err
				}
			}
			var needed *string
			if err := tx.QueryRow(ctx, "SELECT build_needed($1)", r.Build).Scan(&needed); err != nil {
				return err
			}
			if needed != nil {
				done.Kept[*needed]++
				return nil
			}
			for _, sql := range []string{
				"UPDATE alert_version SET assessment_id=NULL WHERE assessment_id IN (SELECT id FROM assessment WHERE revision_id=$1)",
				"UPDATE assessment_review SET assessment_id=NULL WHERE assessment_id IN (SELECT id FROM assessment WHERE revision_id=$1)",
				"DELETE FROM assessment WHERE revision_id=$1",
				"DELETE FROM dependency_edge WHERE child_id IN (SELECT id FROM component_occurrence WHERE revision_id=$1)",
				"DELETE FROM component_occurrence WHERE revision_id=$1",
				"UPDATE build SET revision_id=NULL WHERE revision_id=$1",
				"DELETE FROM sbom_revision WHERE id=$1",
			} {
				if _, err := tx.Exec(ctx, sql, r.ID); err != nil {
					return err
				}
			}
			// The name of a build stays while the history of an alert mentions it.
			if _, err := tx.Exec(ctx, `DELETE FROM build b WHERE id=$1 AND NOT EXISTS(SELECT FROM sbom_revision WHERE build_id=b.id) AND NOT EXISTS(SELECT FROM alert WHERE build_id=b.id)
 AND NOT EXISTS(SELECT FROM alert_version WHERE build_id=b.id) AND NOT EXISTS(SELECT FROM retention_hold WHERE build_id=b.id)`, r.Build); err != nil {
				return err
			}
			done.Inventories++
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// Each step removes up to $1 rows and returns how many.
var steps = []struct {
	count func(*Removed) *int64
	sql   string
}{
	// Only a title and a link remain of old news. The weight A marks the title.
	{func(r *Removed) *int64 { return &r.Texts }, `WITH old AS (SELECT r.id,d.id AS document FROM document d JOIN source s ON s.id=d.source_id JOIN document_revision r ON r.document_id=d.id
  WHERE d.kind='article' AND r.fetched_at<now()-coalesce(s.article_days,(SELECT articles FROM retention_setting))*interval '1 day' AND (r.body<>'' OR r.raw<>'') LIMIT $1),
 cut AS (UPDATE document_revision r SET body='',raw='' FROM old WHERE r.id=old.id),
 less AS (UPDATE document d SET search=ts_filter(search,'{a}') FROM old WHERE d.revision_id=old.id)
 SELECT count(*) FROM old`},
	{func(r *Removed) *int64 { return &r.Notifications }, `WITH old AS MATERIALIZED (SELECT n.id FROM notification n WHERE n.created_at<now()-(SELECT notifications FROM retention_setting)*interval '1 day'
  AND NOT EXISTS(SELECT FROM notification_alert x JOIN alert a ON a.id=x.alert_id WHERE x.notification_id=n.id AND a.closed_at IS NULL)
  AND NOT EXISTS(SELECT FROM delivery WHERE notification_id=n.id AND state IN ('pending','sending','held')) LIMIT $1)
 SELECT remove_notifications(array_agg(id)) FROM old`},
	{func(r *Removed) *int64 { return &r.Alerts }, `WITH old AS MATERIALIZED (SELECT a.id FROM alert a WHERE a.closed_at<now()-(SELECT alerts FROM retention_setting)*interval '1 day'
  AND NOT EXISTS(SELECT FROM retention_hold h WHERE h.service_id=a.service_id AND h.released_at IS NULL AND (h.expires_at IS NULL OR h.expires_at>now())
   AND (h.build_id IS NULL OR h.build_id=a.build_id OR EXISTS(SELECT FROM alert_version WHERE alert_id=a.id AND build_id=h.build_id))) LIMIT $1)
 SELECT remove_alerts(array_agg(id)) FROM old`},
	// The newest summary of a vulnerability belongs to its record.
	{func(r *Removed) *int64 { return &r.Digests }, `WITH old AS MATERIALIZED (SELECT p.id FROM public_digest p JOIN job j ON j.id=p.job_id WHERE p.created_at<now()-(SELECT digests FROM retention_setting)*interval '1 day'
  AND j.state NOT IN ('queued','running') AND (p.kind<>'vulnerability' OR EXISTS(SELECT FROM public_digest n WHERE n.vulnerability_id=p.vulnerability_id AND n.id>p.id AND n.finished_at IS NOT NULL)) LIMIT $1)
 SELECT remove_digests(array_agg(id)) FROM old`},
	{func(r *Removed) *int64 { return &r.Digests }, `WITH old AS MATERIALIZED (SELECT e.id FROM surface_extraction e JOIN job j ON j.id=e.job_id WHERE e.created_at<now()-(SELECT digests FROM retention_setting)*interval '1 day'
  AND j.state NOT IN ('queued','running') AND (e.finished_at IS NULL OR EXISTS(SELECT FROM surface_extraction n WHERE n.vulnerability_id=e.vulnerability_id AND n.id>e.id AND n.finished_at IS NOT NULL)) LIMIT $1)
 SELECT remove_surface_extractions(array_agg(id)) FROM old`},
	{func(r *Removed) *int64 { return &r.Articles }, `WITH old AS MATERIALIZED (SELECT d.id FROM document d JOIN document_revision c ON c.id=d.revision_id WHERE d.kind='article'
  AND c.fetched_at<now()-(SELECT digests FROM retention_setting)*interval '1 day' AND NOT EXISTS(SELECT FROM notification_item WHERE document_id=d.id)
  AND NOT EXISTS(SELECT FROM public_digest WHERE document_id=d.id)
  AND NOT EXISTS(SELECT FROM document_revision r JOIN digest_source s ON s.revision_id=r.id WHERE r.document_id=d.id)
  AND NOT EXISTS(SELECT FROM document_revision r JOIN surface_source s ON s.revision_id=r.id WHERE r.document_id=d.id) LIMIT $1)
 SELECT remove_articles(array_agg(id)) FROM old`},
	{func(r *Removed) *int64 { return &r.Audit }, "SELECT remove_audit_events($1)"},
	// The last run of each source stays, since the source page shows it.
	{func(r *Removed) *int64 { return &r.Runs }, `WITH old AS (DELETE FROM fetch_run WHERE id IN (SELECT f.id FROM fetch_run f WHERE f.finished_at<now()-(SELECT runs FROM retention_setting)*interval '1 day'
  AND EXISTS(SELECT FROM fetch_run n WHERE n.source_id=f.source_id AND n.id>f.id) LIMIT $1) RETURNING id)
 SELECT count(*) FROM old`},
	// The state of an inventory, a bundle or a summary is that of its job.
	{func(r *Removed) *int64 { return &r.Runs }, `WITH old AS (DELETE FROM job WHERE id IN (SELECT j.id FROM job j WHERE j.finished_at<now()-(SELECT runs FROM retention_setting)*interval '1 day'
  AND j.state NOT IN ('queued','running') AND NOT EXISTS(SELECT FROM fetch_run WHERE job_id=j.id) AND NOT EXISTS(SELECT FROM idempotency WHERE job_id=j.id)
  AND NOT EXISTS(SELECT FROM sbom_revision WHERE job_id=j.id) AND NOT EXISTS(SELECT FROM bundle_import WHERE job_id=j.id) AND NOT EXISTS(SELECT FROM public_digest WHERE job_id=j.id)
  AND NOT EXISTS(SELECT FROM surface_extraction WHERE job_id=j.id) LIMIT $1) RETURNING id)
 SELECT count(*) FROM old`},
}
