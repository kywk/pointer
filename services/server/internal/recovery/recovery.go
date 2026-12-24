// Package recovery brings a restored copy back into service. What waited to be
// sent when the copy was taken may have left since, so it is held first.
package recovery

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pointer/server/internal/identity"
	"pointer/server/internal/notification"
	"pointer/server/internal/platform"
)

// Guard blocks until the database is ready and known. It recognizes a restored
// copy by itself, so that a forgotten command cannot repeat old messages.
func Guard(ctx context.Context, db *pgxpool.Pool) error {
	for {
		if platform.Ready(ctx, db) {
			err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error { _, err := begin(ctx, tx); return err })
			if err == nil {
				return nil
			}
			if ctx.Err() == nil {
				log.Print("database identity unavailable")
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// Report is what the operator sees after a restoration.
type Report struct {
	DataAt    time.Time  `json:"dataAt"`
	StoppedAt *time.Time `json:"stoppedAt"`
	StartedAt time.Time  `json:"startedAt"`
	Resumed   int        `json:"resumed"`
	Outdated  int        `json:"outdated"`
	Held      int        `json:"held"`
}

// Recover checks the master key and records when the former service stopped.
// Deliveries that were due only after that moment cannot have been sent.
func Recover(ctx context.Context, db *pgxpool.Pool, auth *identity.Server, stopped *time.Time) (r Report, err error) {
	if !platform.Ready(ctx, db) {
		return r, errors.New("the database is not migrated to this version")
	}
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if err := auth.VerifyKey(ctx, tx); err != nil {
			return err
		}
		if _, err := begin(ctx, tx); err != nil {
			return err
		}
		var id int64
		var known *time.Time
		err := tx.QueryRow(ctx, "SELECT id,data_at,stopped_at,started_at FROM recovery ORDER BY id DESC LIMIT 1 FOR UPDATE").Scan(&id, &r.DataAt, &known, &r.StartedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("this database is not a restored copy")
		}
		if err != nil {
			return err
		}
		if stopped != nil {
			if known != nil && !known.Equal(*stopped) {
				return errors.New("another time of the interruption is on record already")
			}
			if stopped.Before(r.DataAt) || stopped.After(r.StartedAt) {
				return errors.New("the interruption must lie between the backup and the restoration")
			}
			resumed, err := notification.Resume(ctx, tx, *stopped)
			if err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, "UPDATE recovery SET stopped_at=$2,resumed=resumed+$3 WHERE id=$1", id, *stopped, resumed); err != nil {
				return err
			}
		}
		return tx.QueryRow(ctx, "SELECT stopped_at,resumed,outdated,(SELECT count(*) FROM delivery WHERE state='held') FROM recovery WHERE id=$1", id).Scan(&r.StoppedAt, &r.Resumed, &r.Outdated, &r.Held)
	})
	return r, err
}

// begin holds the deliveries of a copy once and reports whether it did.
func begin(ctx context.Context, tx pgx.Tx) (bool, error) {
	var copied bool
	if err := tx.QueryRow(ctx, "SELECT database<>present_database() FROM installation FOR UPDATE").Scan(&copied); err != nil || !copied {
		return false, err
	}
	var id int64
	// A copy contains the row of its own backup as unfinished. Without such a
	// row, the last recorded activity tells the age of the data.
	if err := tx.QueryRow(ctx, `INSERT INTO recovery(data_at) SELECT coalesce((SELECT started_at FROM backup_run WHERE state='running' ORDER BY id DESC LIMIT 1),
  greatest((SELECT max(happened_at) FROM audit_event),(SELECT max(greatest(created_at,finished_at)) FROM job),(SELECT max(created_at) FROM notification)),now()) RETURNING id`).Scan(&id); err != nil {
		return false, err
	}
	for _, sql := range []string{
		"UPDATE installation SET database=present_database()",
		"UPDATE backup_run SET state='restored',finished_at=now() WHERE state='running'",
		// Somebody may have signed out, or lost access, after the copy was taken.
		"DELETE FROM web_session", "DELETE FROM login_challenge",
		// Every source is behind now. It gets one interval before that is news.
		"UPDATE source SET active_since=now(),next_run=now() WHERE enabled",
		"INSERT INTO audit_event(actor,action,target,result) VALUES('system','recovery.begin','1','success')",
	} {
		if _, err := tx.Exec(ctx, sql); err != nil {
			return false, err
		}
	}
	held, outdated, err := notification.Hold(ctx, tx, id)
	if err != nil {
		return false, err
	}
	_, err = tx.Exec(ctx, "UPDATE recovery SET outdated=$2 WHERE id=$1", id, outdated)
	log.Printf("restored copy recognized, %d deliveries held", held)
	return true, err
}
