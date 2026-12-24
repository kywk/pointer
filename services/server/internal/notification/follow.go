package notification

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// item is a piece of public intelligence that a notification lists. The score
// is kept as announced.
type item struct {
	Vulnerability *int64   `json:"vulnerability,omitempty"`
	Document      *int64   `json:"document,omitempty"`
	Score         *float64 `json:"score,omitempty"`
	KEV           bool     `json:"kev"`
}

// maxItems bounds one notification. The list itself shows everything.
const maxItems = 200

// Follow tells the readers of one watchlist what is new for it and reports
// whether a list was due. A quiet list is looked at every five minutes. After
// a notification, further news waits up to an hour and arrives together.
func Follow(ctx context.Context, db *pgxpool.Pool) (due bool, err error) {
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, newTeams); err != nil {
			return err
		}
		var id, audience int64
		var account *int64
		var now, since time.Time
		// A document can become visible some time after its own timestamp. The
		// last minutes are read again, and what was announced is left out.
		err := tx.QueryRow(ctx, `SELECT w.id,w.account_id,coalesce((SELECT id FROM audience WHERE team_id=w.team_id),0),now(),greatest(w.starts_at,w.checked_at-interval '10 minutes')
 FROM watchlist w WHERE w.deleted_at IS NULL AND w.notify AND w.next_check<=now()
  AND (w.account_id IS NULL OR EXISTS(SELECT FROM account WHERE id=w.account_id AND enabled))
  AND NOT EXISTS(SELECT FROM team WHERE id=w.team_id AND disabled_at IS NOT NULL) ORDER BY w.next_check LIMIT 1 FOR UPDATE SKIP LOCKED`).
			Scan(&id, &account, &audience, &now, &since)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		due = true
		// The first load of a feed also brings older reports.
		rows, err := tx.Query(ctx, `WITH told AS MATERIALIZED (SELECT i.* FROM notification_item i JOIN notification n ON n.id=i.notification_id WHERE n.watchlist_id=$1),
 news AS (SELECT v.id AS vulnerability,NULL::bigint AS document,v.score,v.kev,v.noted_at AS at FROM vulnerability v WHERE v.noted_at>$2 AND v.id IN (SELECT id FROM watched_vulnerabilities($1))
   AND NOT EXISTS(SELECT FROM told WHERE vulnerability_id=v.id AND (kev OR NOT v.kev) AND severity_class(score)>=severity_class(v.score))
  UNION ALL SELECT NULL,a.id,NULL,false,a.at FROM article a WHERE a.at>now()-interval '7 days' AND NOT a.withdrawn AND a.id IN (SELECT id FROM watched_articles($1))
   AND NOT EXISTS(SELECT FROM told WHERE document_id=a.id) AND (SELECT min(fetched_at) FROM document_revision WHERE document_id=a.id)>$2)
 SELECT vulnerability,document,score::float8,kev,count(*) OVER () FROM news ORDER BY kev DESC,score DESC NULLS LAST,at DESC LIMIT $3`, id, since, maxItems)
		if err != nil {
			return err
		}
		var total int
		items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (i item, err error) {
			return i, row.Scan(&i.Vulnerability, &i.Document, &i.Score, &i.KEV, &total)
		})
		if err != nil {
			return err
		}
		pause := 5 * time.Minute
		if len(items) > 0 {
			pause = time.Hour
			if _, err = publish(ctx, tx, message{kind: "watch", occasion: fmt.Sprintf("watch:%d:%d", id, now.UnixMicro()), audience: audience, account: account, watchlist: &id,
				items: items, detail: map[string]any{"total": total}, inside: true, quiet: true}); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, "UPDATE watchlist SET checked_at=now(),next_check=now()+$2 WHERE id=$1", id, pause)
		return err
	})
	return due && err == nil, err
}

// Warn tells the security team about reports of an ongoing attack that no
// reviewed source supports yet. More reports within the hour travel together.
func Warn(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `SELECT a.id,(SELECT id FROM audience WHERE kind='security'),count(*) OVER () FROM article a
 WHERE a.exploitation AND a.unconfirmed AND a.at>now()-interval '3 days' AND NOT EXISTS(SELECT FROM notification WHERE kind='warning' AND created_at>now()-interval '1 hour')
 AND NOT EXISTS(SELECT FROM notification_item i JOIN notification n ON n.id=i.notification_id WHERE n.kind='warning' AND i.document_id=a.id) ORDER BY a.at DESC,a.id DESC LIMIT $1`, maxItems)
	if err != nil {
		return err
	}
	var audience int64
	var total int
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (i item, err error) { return i, row.Scan(&i.Document, &audience, &total) })
	if err != nil || len(items) == 0 {
		return err
	}
	_, err = publish(ctx, tx, message{kind: "warning", occasion: fmt.Sprintf("warning:%d", *items[0].Document), audience: audience, items: items, detail: map[string]any{"total": total}})
	return err
}
