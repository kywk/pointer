package platform

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	leaseTime   = 60 * time.Second
	maxAttempts = 5
)

var errLeaseLost = errors.New("job lease lost")

// Failure carries a code that is safe to publish. Permanent failures are not
// retried. After is how long the other side asked to wait.
type Failure struct {
	Code      string
	Permanent bool
	After     time.Duration
}

func (f Failure) Error() string { return f.Code }

// Partial marks a job whose usable part was committed while some input failed.
type Partial struct{ Result any }

type Job struct {
	ID       int64
	Kind     string
	SourceID *int64
	Payload  json.RawMessage
	DB       *pgxpool.Pool
	lease    string
	attempts int
}

// Write commits business data only while this worker still owns the job, so a
// worker that stalled past its lease cannot publish an outdated result.
func (j *Job) Write(ctx context.Context, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, j.DB, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "SELECT FROM job WHERE id=$1 AND lease=$2 AND state='running' FOR UPDATE", j.ID, j.lease)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errLeaseLost
		}
		return fn(tx)
	})
}

// Advance is a Write that also stores where a repeated run continues. Failures
// before that point do not count, or a long job would fail despite its progress.
func (j *Job) Advance(ctx context.Context, payload any, fn func(pgx.Tx) error) error {
	err := j.Write(ctx, func(tx pgx.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE job SET payload=$2,attempts=1 WHERE id=$1", j.ID, payload)
		return err
	})
	if err == nil {
		j.attempts = 1
	}
	return err
}

type NewJob struct {
	Kind                string
	SourceID, ServiceID *int64
	Payload             any
}

// Enqueue belongs in the transaction that makes the work necessary.
func Enqueue(ctx context.Context, tx pgx.Tx, job NewJob) (id int64, err error) {
	if job.Payload == nil {
		job.Payload = struct{}{}
	}
	err = tx.QueryRow(ctx, "INSERT INTO job(kind,source_id,service_id,payload) VALUES($1,$2,$3,$4) RETURNING id",
		job.Kind, job.SourceID, job.ServiceID, job.Payload).Scan(&id)
	return id, err
}

// Handlers must be idempotent, since an expired lease lets a job run again.
type Handler func(context.Context, *Job) (any, error)

// Lane is one consumer. Separate lanes keep slow downloads from delaying
// inventory imports and matching.
type Lane map[string]Handler

func Consume(ctx context.Context, db *pgxpool.Pool, lanes ...Lane) {
	var wg sync.WaitGroup
	for _, lane := range lanes {
		wg.Go(func() {
			for ctx.Err() == nil {
				if Ready(ctx, db) && lane.next(ctx, db) {
					continue
				}
				select {
				case <-ctx.Done():
				case <-time.After(time.Second):
				}
			}
		})
	}
	wg.Wait()
}

func (l Lane) next(ctx context.Context, db *pgxpool.Pool) bool {
	kinds := make([]string, 0, len(l))
	for kind := range l {
		kinds = append(kinds, kind)
	}
	j := &Job{DB: db}
	err := db.QueryRow(ctx, `UPDATE job SET state='running',lease=gen_random_uuid(),lease_until=now()+$2::interval,
 attempts=attempts+1,started_at=coalesce(started_at,now()) WHERE id=(
  SELECT id FROM job WHERE kind=ANY($1) AND (state='queued' AND run_at<=now() OR state='running' AND lease_until<now())
  ORDER BY run_at,id FOR UPDATE SKIP LOCKED LIMIT 1)
 RETURNING id,kind,source_id,payload,lease::text,attempts`, kinds, leaseTime).
		Scan(&j.ID, &j.Kind, &j.SourceID, &j.Payload, &j.lease, &j.attempts)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
			log.Print("job queue unavailable")
		}
		return false
	}
	work, cancel := context.WithCancel(ctx)
	renewed := make(chan struct{})
	go func() {
		defer close(renewed)
		j.renew(work, cancel)
	}()
	result, err := j.attempt(work, l[j.Kind])
	cancel()
	<-renewed
	j.finish(ctx, result, err)
	return true
}

func (j *Job) attempt(ctx context.Context, handler Handler) (result any, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("job %d %s panicked", j.ID, j.Kind)
			err = Failure{Code: "internal"}
		}
	}()
	if j.attempts > maxAttempts {
		return nil, Failure{Code: "attempts_exhausted", Permanent: true}
	}
	return handler(ctx, j)
}

func (j *Job) renew(ctx context.Context, cancel context.CancelFunc) {
	ticker := time.NewTicker(leaseTime / 4)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tag, err := j.DB.Exec(ctx, "UPDATE job SET lease_until=now()+$3::interval WHERE id=$1 AND lease=$2 AND state='running'", j.ID, j.lease, leaseTime)
			if err == nil && tag.RowsAffected() == 0 {
				cancel()
				return
			}
		}
	}
}

func (j *Job) finish(ctx context.Context, result any, err error) {
	stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	const owned = " WHERE id=$1 AND lease=$2 AND state='running'"
	state := "succeeded"
	var code *string
	var failure Failure
	partial, isPartial := result.(Partial)
	switch {
	case err == nil && isPartial:
		state, result = "partial", partial.Result
	case err == nil:
	case ctx.Err() != nil:
		// A graceful stop hands the job over without waiting for the lease.
		j.DB.Exec(stop, "UPDATE job SET state='queued',lease=NULL,lease_until=NULL,attempts=attempts-1"+owned, j.ID, j.lease)
		log.Printf("job %d %s released", j.ID, j.Kind)
		return
	default:
		if !errors.As(err, &failure) {
			failure.Code = "internal"
		}
		code = &failure.Code
		if !failure.Permanent && j.attempts < maxAttempts {
			delay := max(time.Duration(5<<(2*(j.attempts-1)))*time.Second, min(failure.After, time.Hour))
			j.DB.Exec(stop, "UPDATE job SET state='queued',lease=NULL,lease_until=NULL,error_code=$3,run_at=now()+$4::interval"+owned, j.ID, j.lease, code, delay)
			log.Printf("job %d %s retry code=%s", j.ID, j.Kind, failure.Code)
			return
		}
		state, result = "failed", nil
	}
	_, err = j.DB.Exec(stop, "UPDATE job SET state=$3,result=$4,error_code=$5,lease=NULL,lease_until=NULL,finished_at=now(),failures=failures+($3='failed')::int"+owned, j.ID, j.lease, state, result, code)
	if err != nil {
		log.Printf("job %d %s result not stored", j.ID, j.Kind)
		return
	}
	log.Printf("job %d %s %s", j.ID, j.Kind, state)
}

// Drain runs due jobs until none is left and returns how many ran. Tests use
// it to advance the queue without waiting for a consumer.
func Drain(ctx context.Context, db *pgxpool.Pool, lane Lane) (n int) {
	for lane.next(ctx, db) {
		n++
	}
	return n
}
