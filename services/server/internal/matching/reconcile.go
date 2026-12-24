package matching

import (
	"context"
	"log"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pointer/server/internal/platform"
)

// Schedule looks once a minute for comparisons that nobody works on.
func Schedule(ctx context.Context, db *pgxpool.Pool) {
	for ctx.Err() == nil {
		if platform.Ready(ctx, db) {
			if err := Reconcile(ctx, db); err != nil && ctx.Err() == nil {
				log.Print("matching reconciliation unavailable")
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Minute):
		}
	}
}

// Reconcile repeats failed comparisons and adds the missing ones. The pause
// doubles from five minutes to an hour, so a lasting error costs little.
func Reconcile(ctx context.Context, db *pgxpool.Pool) error {
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		// Two workers would otherwise both miss the job that the other adds.
		var free bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(hashtext('matching'))").Scan(&free); err != nil || !free {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE job SET state='queued',attempts=0,run_at=now(),finished_at=NULL
 WHERE kind='match' AND state='failed' AND finished_at<now()-least(interval '1 hour',interval '5 minutes'*2^least(failures-1,4))`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO job(kind,service_id,payload) SELECT 'match',b.service_id,jsonb_build_object('revision',r.id)
 FROM sbom_revision r JOIN build b ON b.revision_id=r.id JOIN service s ON s.id=b.service_id AND s.disabled_at IS NULL WHERE r.matched_at IS NULL
 AND NOT EXISTS(SELECT FROM job j WHERE j.kind='match' AND j.state IN ('queued','running','failed') AND j.payload->>'revision'=r.id::text)`)
		return err
	})
}
