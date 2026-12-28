// Package surface extracts affected functional surfaces, symbols, and trigger
// conditions strictly from public vulnerability intelligence using public AI.
// It never reads or transmits company inventories, services, builds, or alerts.
package surface

import (
	"bytes"
	"context"
	"errors"
	"log"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pointer/server/internal/ai"
	"pointer/server/internal/platform"
)

const waiting = 4

const (
	idle = 15 * time.Second
	busy = 2 * time.Second
)

// Service plans and runs public functional surface extractions.
type Service struct {
	db *pgxpool.Pool
	ai *ai.Assistant
}

func New(db *pgxpool.Pool, assistant *ai.Assistant) *Service {
	return &Service{db: db, ai: assistant}
}

// Schedule looks for public confirmed vulnerabilities that do not yet have an
// up-to-date functional surface extraction.
func (s *Service) Schedule(ctx context.Context) {
	for ctx.Err() == nil {
		pause := idle
		if platform.Ready(ctx, s.db) {
			var err error
			if pause, err = s.Plan(ctx); err != nil && ctx.Err() == nil {
				log.Print("surface planning unavailable")
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
	}
}

// Plan enqueues at most one ai.surface extraction job based solely on public
// intelligence fields (kev, score, noted_at) so external AI providers never
// learn which vulnerabilities affect company services.
func (s *Service) Plan(ctx context.Context) (pause time.Duration, err error) {
	pause = busy
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL jit=off"); err != nil {
			return err
		}
		var free bool
		err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM surface_extraction e JOIN job j ON j.id=e.job_id WHERE j.state IN ('queued','running'))<$1
 AND (SELECT count(*) FROM job j WHERE j.kind IN ('ai.digest','ai.surface') AND j.created_at>now()-interval '1 day'
    AND NOT EXISTS(SELECT FROM public_digest t WHERE t.job_id=j.id AND t.kind='test'))<s.daily_limit
 FROM ai_setting s WHERE mode<>'off' FOR UPDATE SKIP LOCKED`, waiting).Scan(&free)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && !free {
			return nil
		}
		if err != nil {
			return err
		}
		pause = idle
		var vulnID, newest int64
		err = tx.QueryRow(ctx, `SELECT v.id,
 (SELECT coalesce(max(d.revision_id),0) FROM document_vulnerability l JOIN document d ON d.id=l.document_id JOIN document_revision r ON r.id=d.revision_id
  WHERE l.vulnerability_id=v.id AND NOT r.withdrawn) AS newest
 FROM vulnerability v
 WHERE v.confirmed AND NOT v.withdrawn AND v.merged_into IS NULL
  AND EXISTS(SELECT FROM document_vulnerability l JOIN document d ON d.id=l.document_id JOIN document_revision r ON r.id=d.revision_id
   WHERE l.vulnerability_id=v.id AND NOT r.withdrawn)
  AND NOT EXISTS(SELECT FROM surface_extraction e JOIN job j ON j.id=e.job_id WHERE e.vulnerability_id=v.id AND (
   (e.finished_at IS NOT NULL AND e.seen>=(SELECT coalesce(max(d2.revision_id),0) FROM document_vulnerability l2 JOIN document d2 ON d2.id=l2.document_id JOIN document_revision r2 ON r2.id=d2.revision_id WHERE l2.vulnerability_id=v.id AND NOT r2.withdrawn))
   OR j.state IN ('queued','running')
   OR (j.state='failed' AND e.created_at>=(SELECT changed_at FROM ai_setting) AND (
    e.created_at>now()-interval '6 hours'
    OR (SELECT count(*) FROM surface_extraction f JOIN job fj ON fj.id=f.job_id
        WHERE f.vulnerability_id=v.id AND f.finished_at IS NULL AND fj.state='failed'
          AND f.created_at>=(SELECT changed_at FROM ai_setting))>=3
   ))
  ))
 ORDER BY v.kev DESC,v.score DESC NULLS LAST,v.noted_at DESC NULLS LAST,v.id DESC LIMIT 1`).Scan(&vulnID, &newest)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var revisions []int64
		err = tx.QueryRow(ctx, `SELECT array_agg(revision_id ORDER BY news,place) FROM (
 SELECT d.revision_id,d.kind='article' AS news,
  row_number() OVER (PARTITION BY d.kind='article' ORDER BY CASE WHEN d.kind='article' THEN '' ELSE o.trust END,r.body='',coalesce(r.published_at,r.fetched_at) DESC,d.id DESC) AS place
 FROM document_vulnerability l JOIN document d ON d.id=l.document_id JOIN document_revision r ON r.id=d.revision_id JOIN source o ON o.id=d.source_id
 WHERE l.vulnerability_id=$1 AND NOT r.withdrawn
) x WHERE place<=4`, vulnID).Scan(&revisions)
		if err != nil || len(revisions) == 0 {
			return err
		}
		pause = 0
		var basis []byte
		err = tx.QueryRow(ctx, `SELECT sha256(convert_to(
 coalesce((SELECT string_agg(r.title||chr(1)||r.body,chr(2) ORDER BY t.place)
  FROM unnest($1::bigint[]) WITH ORDINALITY t(id,place) JOIN document_revision r ON r.id=t.id),'')
 || chr(3) ||
 coalesce((SELECT string_agg(a.package_key||chr(1)||a.name||chr(1)||a.release||chr(1)||a.otherwise||chr(1)||a.spans::text,chr(2)
  ORDER BY a.package_key,a.name,a.release,a.otherwise,a.spans::text)
  FROM unnest($1::bigint[]) WITH ORDINALITY t(id,place) JOIN affected_package a ON a.revision_id=t.id),'')
 ,'UTF8'))`, revisions).Scan(&basis)
		if err != nil {
			return err
		}
		var lastID int64
		var lastBasis []byte
		err = tx.QueryRow(ctx, `SELECT id,basis FROM surface_extraction WHERE vulnerability_id=$1 AND finished_at IS NOT NULL ORDER BY id DESC LIMIT 1`, vulnID).Scan(&lastID, &lastBasis)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil && bytes.Equal(lastBasis, basis) {
			if _, err = tx.Exec(ctx, "UPDATE surface_extraction SET seen=$2 WHERE id=$1", lastID, newest); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, "UPDATE vulnerable_surface SET seen=$2 WHERE vulnerability_id=$1 AND seen<$2", vulnID, newest)
			return err
		}
		jobID, err := platform.Enqueue(ctx, tx, platform.NewJob{Kind: "ai.surface"})
		if err != nil {
			return err
		}
		var extID int64
		err = tx.QueryRow(ctx, `INSERT INTO surface_extraction(job_id,vulnerability_id,basis,seen) VALUES($1,$2,$3,$4) RETURNING id`,
			jobID, vulnID, basis, newest).Scan(&extID)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO surface_source(extraction_id,number,revision_id) SELECT $1,place,id FROM unnest($2::bigint[]) WITH ORDINALITY t(id,place)`,
			extID, revisions)
		return err
	})
	if err != nil {
		pause = idle
	}
	return pause, err
}
