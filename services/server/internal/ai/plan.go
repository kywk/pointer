package ai

import (
	"bytes"
	"context"
	"errors"
	"log"
	"time"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/platform"
)

// Few digests wait at a time. During an outage no queue builds up, and the
// latest news comes first once the provider answers again.
const waiting = 4

const (
	idle = 15 * time.Second // Nothing new to write about.
	busy = 2 * time.Second  // Switched off, or enough digests on their way.
)

// Schedule looks for public documents that nobody has summarized yet.
func (a *Assistant) Schedule(ctx context.Context) {
	for ctx.Err() == nil {
		pause := idle
		if platform.Ready(ctx, a.db) {
			var err error
			if pause, err = a.Plan(ctx); err != nil && ctx.Err() == nil {
				log.Print("digest planning unavailable")
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
	}
}

// subject is what a digest is about. Basis identifies the texts and seen is
// the newest revision among them.
type subject struct {
	kind                    string
	document, vulnerability *int64
	day                     *time.Time
	basis                   []byte
	seen                    int64
}

// Plan starts at most one digest and tells how long to wait before the next
// look, which is not at all after it found something. The choice depends on public data alone. Neither watchlists nor alerts, and no
// click of a reader, reveal to the provider what matters to the company.
func (a *Assistant) Plan(ctx context.Context) (pause time.Duration, err error) {
	pause = busy
	err = pgx.BeginFunc(ctx, a.db, func(tx pgx.Tx) error {
		// Compiling these queries takes longer than running them.
		if _, err := tx.Exec(ctx, "SET LOCAL jit=off"); err != nil {
			return err
		}
		var free bool
		// The lock keeps several workers from planning the same digest.
		err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM digest WHERE state='waiting' AND kind<>'test')<$1
 AND (SELECT count(*) FROM job j WHERE j.kind IN ('ai.digest','ai.surface') AND j.created_at>now()-interval '1 day'
    AND NOT EXISTS(SELECT FROM public_digest t WHERE t.job_id=j.id AND t.kind='test'))<s.daily_limit FROM ai_setting s WHERE mode<>'off' FOR UPDATE SKIP LOCKED`, waiting).Scan(&free)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && !free {
			return nil
		}
		if err != nil {
			return err
		}
		pause = idle
		s, revisions, err := next(ctx, tx)
		if err != nil || s == nil {
			return err
		}
		pause = 0
		err = tx.QueryRow(ctx, `SELECT sha256(convert_to(coalesce(string_agg(r.title||chr(1)||r.body,chr(2) ORDER BY t.place),''),'UTF8')) FROM unnest($1::bigint[]) WITH ORDINALITY t(id,place) JOIN document_revision r ON r.id=t.id`, revisions).
			Scan(&s.basis)
		if err != nil {
			return err
		}
		if s.kind != "daily" {
			// Sources often touch a record without changing its text.
			var last int64
			var basis []byte
			err = tx.QueryRow(ctx, `SELECT id,basis FROM public_digest WHERE (document_id=$1 OR vulnerability_id=$2) AND finished_at IS NOT NULL ORDER BY id DESC LIMIT 1`, s.document, s.vulnerability).Scan(&last, &basis)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if err == nil && bytes.Equal(basis, s.basis) {
				_, err = tx.Exec(ctx, "UPDATE public_digest SET seen=$2 WHERE id=$1", last, s.seen)
				return err
			}
		}
		_, err = start(ctx, tx, *s, revisions)
		return err
	})
	if err != nil {
		pause = idle
	}
	return pause, err
}

func start(ctx context.Context, tx pgx.Tx, s subject, revisions []int64) (id int64, err error) {
	job, err := platform.Enqueue(ctx, tx, platform.NewJob{Kind: "ai.digest"})
	if err != nil {
		return 0, err
	}
	err = tx.QueryRow(ctx, `INSERT INTO public_digest(job_id,kind,document_id,vulnerability_id,day,basis,seen) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
		job, s.kind, s.document, s.vulnerability, s.day, s.basis, s.seen).Scan(&id)
	if err != nil {
		return 0, err
	}
	_, err = tx.Exec(ctx, "INSERT INTO digest_source(digest_id,number,revision_id) SELECT $1,place,id FROM unnest($2::bigint[]) WITH ORDINALITY t(id,place)", id, revisions)
	return id, err
}

// tried ends the attempts for a subject p for a while after failures, and for
// good after three of them. New settings start again.
const tried = `(p.state='waiting' OR p.state='failed' AND p.created_at>=(SELECT changed_at FROM ai_setting) AND (p.created_at>now()-interval '6 hours'
  OR (SELECT count(*) FROM digest f WHERE f.kind=p.kind AND (f.document_id=p.document_id OR f.vulnerability_id=p.vulnerability_id OR f.day=p.day) AND f.state='failed' AND f.created_at>=(SELECT changed_at FROM ai_setting))>=3))`

// next returns the most important subject without an up-to-date digest, and
// the revisions to send. The day comes first, then known attacks, then news.
func next(ctx context.Context, tx pgx.Tx) (*subject, []int64, error) {
	s := &subject{kind: "daily"}
	var revisions []int64
	// The day ends at the hour that the company chose for its daily overview.
	err := tx.QueryRow(ctx, `WITH clock AS (SELECT time_zone AS zone,(date_trunc('day',now() AT TIME ZONE time_zone)+daily_at::time) AS today FROM notification_setting),
 period AS (SELECT zone,CASE WHEN today AT TIME ZONE zone<=now() THEN today ELSE today-interval '1 day' END AS ends FROM clock),
 span AS (SELECT ends::date AS day,(ends-interval '1 day') AT TIME ZONE zone AS since,ends AT TIME ZONE zone AS until FROM period),
 news AS (SELECT d.revision_id,0 AS part,row_number() OVER (ORDER BY n.exploitation DESC,n.at DESC,n.id DESC) AS place FROM span,article n JOIN document d ON d.id=n.id WHERE NOT n.withdrawn AND n.at>since AND n.at<=until),
 flaws AS (SELECT v.id,row_number() OVER (ORDER BY v.kev DESC,v.score DESC NULLS LAST,v.noted_at DESC) AS place FROM span,vulnerability v
  WHERE v.noted_at>since AND v.noted_at<=until AND NOT v.withdrawn AND v.confirmed AND (v.kev OR v.score>=9)),
 parts AS (SELECT revision_id,part,place FROM news WHERE place<=25
  UNION ALL SELECT lead.revision_id,1,place FROM flaws JOIN LATERAL (SELECT d.revision_id FROM document_vulnerability l JOIN document d ON d.id=l.document_id JOIN document_revision r ON r.id=d.revision_id JOIN source o ON o.id=d.source_id
   WHERE l.vulnerability_id=flaws.id AND d.kind='vulnerability' AND NOT r.withdrawn ORDER BY o.trust,r.body='',d.id LIMIT 1) lead ON true WHERE place<=15)
 SELECT day,(SELECT array_agg(revision_id ORDER BY part,place) FROM (SELECT DISTINCT ON (revision_id) * FROM parts ORDER BY revision_id,part,place) x) FROM span
 WHERE NOT EXISTS(SELECT FROM digest p WHERE p.day=span.day AND (p.state='done' OR `+tried+`))`).Scan(&s.day, &revisions)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, err
	}
	if len(revisions) > 0 {
		return s, revisions, nil
	}
	s = &subject{}
	// A roundup that lists many numbers says little about each of them.
	err = tx.QueryRow(ctx, `WITH recent AS (SELECT n.id,n.at,n.exploitation,d.revision_id FROM article n JOIN document d ON d.id=n.id WHERE n.at>now()-interval '7 days' AND NOT n.withdrawn),
 told AS (SELECT l.vulnerability_id AS id,max(r.at) AS at FROM recent r JOIN document_vulnerability l ON l.document_id=r.id WHERE (SELECT count(*) FROM document_vulnerability x WHERE x.document_id=r.id)<=5 GROUP BY 1),
 flaws AS (SELECT id,at FROM told UNION ALL SELECT id,noted_at FROM vulnerability WHERE noted_at>now()-interval '7 days' AND (kev OR score>=9)),
 subjects AS (SELECT 'article' AS kind,id AS document_id,NULL::bigint AS vulnerability_id,at,exploitation AS urgent,revision_id AS newest FROM recent
  UNION ALL SELECT 'vulnerability',NULL,v.id,f.at,v.kev,(SELECT max(d.revision_id) FROM document_vulnerability l JOIN document d ON d.id=l.document_id WHERE l.vulnerability_id=v.id)
   FROM (SELECT id,max(at) AS at FROM flaws GROUP BY 1) f JOIN vulnerability v ON v.id=f.id WHERE NOT v.withdrawn AND v.merged_into IS NULL)
 SELECT kind,document_id,vulnerability_id,newest FROM subjects s WHERE NOT EXISTS(SELECT FROM digest p WHERE (p.document_id=s.document_id OR p.vulnerability_id=s.vulnerability_id)
  AND (p.state='done' AND (p.seen>=s.newest OR p.kind='vulnerability' AND p.created_at>now()-interval '6 hours') OR `+tried+`))
 ORDER BY urgent DESC,at DESC,kind,newest DESC LIMIT 1`).Scan(&s.kind, &s.document, &s.vulnerability, &s.seen)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	// Advisories tell what is known and reports what happened, so both have room.
	err = tx.QueryRow(ctx, `SELECT array_agg(revision_id ORDER BY news,place) FROM (SELECT d.revision_id,d.kind='article' AS news,
  row_number() OVER (PARTITION BY d.kind='article' ORDER BY CASE WHEN d.kind='article' THEN '' ELSE o.trust END,r.body='',coalesce(r.published_at,r.fetched_at) DESC,d.id DESC) AS place
  FROM document d JOIN document_revision r ON r.id=d.revision_id JOIN source o ON o.id=d.source_id
  WHERE NOT r.withdrawn AND (d.id=$1 OR d.id IN (SELECT document_id FROM document_vulnerability WHERE vulnerability_id=$2))) x WHERE place<=4`, s.document, s.vulnerability).Scan(&revisions)
	return s, revisions, err
}
