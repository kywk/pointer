package platform_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pointer/server/internal/platform"
	"pointer/server/internal/testdb"
)

func enqueue(t *testing.T, db *pgxpool.Pool) (id int64) {
	t.Helper()
	err := pgx.BeginFunc(context.Background(), db, func(tx pgx.Tx) (err error) {
		id, err = platform.Enqueue(context.Background(), tx, platform.NewJob{Kind: "match"})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func lane(fn platform.Handler) platform.Lane { return platform.Lane{"match": fn} }

func state(t *testing.T, db *pgxpool.Pool, id int64) string {
	return testdb.Value[string](t, db, "SELECT concat_ws(' ',state,attempts,error_code) FROM job WHERE id=$1", id)
}

// A stalled worker loses its lease. Another one finishes the job, and the late
// write of the first is refused.
func TestLostLeaseCannotWrite(t *testing.T) {
	db := testdb.New(t)
	ctx := context.Background()
	id := enqueue(t, db)
	var late error
	platform.Drain(ctx, db, lane(func(ctx context.Context, stalled *platform.Job) (any, error) {
		testdb.Exec(t, db, "UPDATE job SET lease_until=now()-interval '1 second'")
		platform.Drain(ctx, db, lane(func(ctx context.Context, j *platform.Job) (any, error) {
			return map[string]string{"by": "second"}, j.Write(ctx, func(tx pgx.Tx) error { return nil })
		}))
		late = stalled.Write(ctx, func(pgx.Tx) error {
			t.Error("the lost lease still wrote")
			return nil
		})
		return map[string]string{"by": "first"}, nil
	}))
	if late == nil {
		t.Error("the late write was accepted")
	}
	if got := testdb.Value[string](t, db, "SELECT result->>'by' FROM job WHERE id=$1", id); got != "second" {
		t.Errorf("result %s", got)
	}
}

func TestRetryThenGiveUp(t *testing.T) {
	db := testdb.New(t)
	ctx := context.Background()
	id := enqueue(t, db)
	fail := lane(func(context.Context, *platform.Job) (any, error) {
		return nil, errors.New("password in a driver error")
	})
	for range 4 {
		if n := platform.Drain(ctx, db, fail); n != 1 {
			t.Fatalf("ran %d", n)
		}
		testdb.Exec(t, db, "UPDATE job SET run_at=now()")
	}
	if got := state(t, db, id); got != "queued 4 internal" {
		t.Error(got)
	}
	platform.Drain(ctx, db, fail)
	if got := state(t, db, id); got != "failed 5 internal" {
		t.Error(got)
	}
	panics := enqueue(t, db)
	platform.Drain(ctx, db, lane(func(context.Context, *platform.Job) (any, error) { panic("x") }))
	if got := state(t, db, panics); got != "queued 1 internal" {
		t.Error(got)
	}
}

// A long job that moves on between failures is not given up. Without progress
// the usual limit applies again.
func TestProgressRestartsAttempts(t *testing.T) {
	db := testdb.New(t)
	ctx := context.Background()
	id := enqueue(t, db)
	run := func(advance bool) {
		testdb.Exec(t, db, "UPDATE job SET run_at=now()")
		platform.Drain(ctx, db, lane(func(ctx context.Context, j *platform.Job) (any, error) {
			if advance {
				if err := j.Advance(ctx, map[string]int{"after": 1}, func(pgx.Tx) error { return nil }); err != nil {
					t.Fatal(err)
				}
			}
			return nil, errors.New("interrupted")
		}))
	}
	for range 7 {
		run(true)
	}
	if got := state(t, db, id); got != "queued 1 internal" {
		t.Error(got)
	}
	for range 4 {
		run(false)
	}
	if got := state(t, db, id); got != "failed 5 internal" {
		t.Error(got)
	}
}

// A graceful stop returns the job at once and does not count as an attempt.
func TestStopReleasesJob(t *testing.T) {
	db := testdb.New(t)
	id := enqueue(t, db)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	platform.Drain(ctx, db, lane(func(ctx context.Context, _ *platform.Job) (any, error) {
		cancel()
		return nil, ctx.Err()
	}))
	if got := state(t, db, id); got != "queued 0" {
		t.Error(got)
	}
}
