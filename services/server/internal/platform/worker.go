package platform

import (
	"context"
	"log"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Each process owns one heartbeat. A missing stop time and a stale last_run
// distinguish a crash from a graceful shutdown.
func Work(ctx context.Context, db *pgxpool.Pool, version string) {
	log.Print("worker started")
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var id string
	var healthy bool
	for ctx.Err() == nil {
		well := false
		if Ready(ctx, db) {
			tick, cancel := context.WithTimeout(ctx, 3*time.Second)
			var err error
			if id == "" {
				err = db.QueryRow(tick, "INSERT INTO worker_heartbeat(version) VALUES($1) RETURNING worker_id::text", version).Scan(&id)
			} else {
				var tag pgconn.CommandTag
				tag, err = db.Exec(tick, "UPDATE worker_heartbeat SET last_run=now(), runs=runs+1 WHERE worker_id=$1", id)
				if err == nil && tag.RowsAffected() == 0 {
					id = "" // Another worker took this one for dead.
				}
			}
			if err == nil {
				_, err = db.Exec(tick, `WITH old_challenges AS (DELETE FROM login_challenge WHERE expires_at<=now()),
    old_sessions AS (DELETE FROM web_session WHERE expires_at<=now()),
    old_keys AS (DELETE FROM idempotency WHERE created_at<=now()-interval '1 day'),
    old_workers AS (DELETE FROM worker_heartbeat WHERE last_run<=now()-interval '7 days')
    DELETE FROM login_attempt WHERE expires_at<=now()`)
			}
			cancel()
			well = err == nil
			if !well {
				log.Print("worker heartbeat failed")
			} else if !healthy {
				log.Print("worker heartbeat completed")
			}
		}
		healthy = well
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	if id != "" {
		stop, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if _, err := db.Exec(stop, "UPDATE worker_heartbeat SET stopped_at=now() WHERE worker_id=$1", id); err != nil {
			log.Print("worker stop record unavailable")
		}
	}
	log.Print("worker stopped")
}
