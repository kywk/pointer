// Package notification tells people about alerts, digests and failures inside
// and outside of Pointer. Reading, delivery and taking over are three facts
// that never change each other.
package notification

import (
	"context"
	"fmt"
	"log"
	"time"
	_ "time/tzdata" // The server image has no zone files.

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pointer/server/internal/platform"
)

// message is one notification before it is stored. The occasion names what
// happened, so that the same event is never announced twice.
type message struct {
	kind, occasion string
	audience       int64
	owners         bool // Only the owners of the team.
	vulnerability  *int64
	urgency        *string
	score          *float64
	kev            bool
	hours          *int
	since, until   *time.Time
	detail         map[string]any
	alerts         []int64
	events         []string
	inside         bool // Never leaves Pointer.
	system         bool // For the system administrators, instead of an audience.
	// When it became due. A copy that was restored later cannot tell whether the
	// former service has sent it, so its deliveries wait for a person.
	at    time.Time
	quiet bool // Shows no popup.
	// News for a watchlist goes to one account or to the audience of a team.
	account, watchlist *int64
	items              []item
}

// publish stores the message with its readers and deliveries in one step. It
// returns no id when the occasion was announced before.
func publish(ctx context.Context, tx pgx.Tx, m message) (id *int64, err error) {
	if m.detail == nil {
		m.detail = map[string]any{}
	}
	if m.system {
		if err = tx.QueryRow(ctx, "SELECT id FROM audience WHERE kind='system'").Scan(&m.audience); err != nil {
			return nil, err
		}
	}
	due := &m.at
	if m.at.IsZero() {
		due = nil
	}
	err = tx.QueryRow(ctx, `WITH n AS (INSERT INTO notification(kind,occasion,audience_id,owners,vulnerability_id,urgency,score,kev,hours,since,until,detail,watchlist_id)
  VALUES($1,$2,nullif($3,0),$4,$5,$6,$7,$8,$9,$10,$11,$12,$18) ON CONFLICT (occasion) DO NOTHING RETURNING id),
 a AS (INSERT INTO notification_alert(notification_id,alert_id,event) SELECT n.id,x.alert,x.event FROM n,unnest($13::bigint[],$14::text[]) x(alert,event)),
 p AS (INSERT INTO notification_recipient(account_id,notification_id,popup) SELECT m.account_id,n.id,a.popups AND NOT $16 FROM n,audience a,audience_members($3,$4) m WHERE a.id=$3
  UNION ALL SELECT $17,n.id,NOT $16 FROM n WHERE $17::bigint IS NOT NULL),
 i AS (INSERT INTO notification_item(notification_id,vulnerability_id,document_id,score,kev) SELECT n.id,x.vulnerability,x.document,x.score,x.kev
  FROM n,jsonb_to_recordset(coalesce($19::jsonb,'[]')) x(vulnerability bigint,document bigint,score numeric,kev boolean)),
 d AS (INSERT INTO delivery(notification_id,channel,target,state,next_at,held_due,error) SELECT n.id,t.channel,t.target,CASE WHEN h.held THEN 'held' ELSE 'pending' END,CASE WHEN NOT h.held THEN now() END,
   CASE WHEN h.held THEN $20::timestamptz END,CASE WHEN h.held THEN 'restored' END
  FROM n,audience_targets($3,$4) t,(SELECT EXISTS(SELECT FROM recovery WHERE started_at>=$20 AND (stopped_at IS NULL OR stopped_at>=$20)) AS held) h WHERE NOT $15)
 SELECT (SELECT id FROM n)`, m.kind, m.occasion, m.audience, m.owners, m.vulnerability, m.urgency, m.score, m.kev, m.hours, m.since, m.until, m.detail,
		m.alerts, m.events, m.inside, m.quiet, m.account, m.watchlist, m.items, due).Scan(&id)
	return id, err
}

// Schedule announces whatever waits. A step that fails runs again next time.
func Schedule(ctx context.Context, db *pgxpool.Pool) {
	for turn := 0; ctx.Err() == nil; turn++ {
		if platform.Ready(ctx, db) {
			steps := []step{Announce}
			if turn%15 == 0 {
				steps = append(steps, Remind, Digest, Watch, Warn, Backup, Matching)
			}
			for _, s := range steps {
				if err := Alone(ctx, db, s); err != nil && ctx.Err() == nil {
					log.Print("notification planning unavailable")
				}
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

// FollowAll serves the watchlists that are due. Broad topics take a while, so
// they never hold up the alerts.
func FollowAll(ctx context.Context, db *pgxpool.Pool) {
	for ctx.Err() == nil {
		due := false
		if platform.Ready(ctx, db) {
			var err error
			if due, err = Follow(ctx, db); err != nil && ctx.Err() == nil {
				log.Print("watchlists unavailable")
			}
		}
		if due {
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
}

type step func(context.Context, pgx.Tx) error

// Teams appear without knowing about their notifications.
const newTeams = "INSERT INTO audience(kind,team_id) SELECT 'team',id FROM team ON CONFLICT DO NOTHING"

// Alone runs one step unless another worker is planning at the moment.
func Alone(ctx context.Context, db *pgxpool.Pool, s step) error {
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		var free bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(hashtext('notification'))").Scan(&free); err != nil || !free {
			return err
		}
		if _, err := tx.Exec(ctx, newTeams); err != nil {
			return err
		}
		return s(ctx, tx)
	})
}

// group collects the alerts of one vulnerability for one audience.
type group struct {
	audience, vulnerability int64
	owners                  bool
	hours                   int
}

func (m *message) add(alert int64, event string, score *float64, kev bool) {
	for i, known := range m.alerts {
		if known == alert {
			m.events[i] = event
			alert = 0
		}
	}
	if alert != 0 {
		m.alerts, m.events = append(m.alerts, alert), append(m.events, event)
	}
	if score != nil && (m.score == nil || *score > *m.score) {
		m.score = score
	}
	m.kev = m.kev || kev
}

// Announce turns waiting notices into immediate notifications. Matching judges
// many services in several steps, so a vulnerability may settle for a moment,
// at most ten seconds. What is not urgent appears in the next digest.
func Announce(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `SELECT n.id,n.created_at,n.alert_id,n.event,n.score::float8,n.kev,a.vulnerability_id,service_audience(a.service_id),
  n.urgency='immediate' AND a.closed_at IS NULL,(SELECT id FROM audience WHERE kind='security')
 FROM notice n JOIN alert a ON a.id=n.alert_id WHERE n.handled_at IS NULL AND a.vulnerability_id IN (
  SELECT b.vulnerability_id FROM notice w JOIN alert b ON b.id=w.alert_id WHERE w.handled_at IS NULL GROUP BY 1
  HAVING max(w.created_at)<now()-interval '2 seconds' OR min(w.created_at)<now()-interval '10 seconds' ORDER BY min(w.id) LIMIT 200)
 ORDER BY n.id FOR UPDATE OF n`)
	if err != nil {
		return err
	}
	var handled []int64
	var order []group
	groups := map[group]*message{}
	immediate := "immediate"
	var id, alert, vulnerability, audience, security int64
	var event string
	var created time.Time
	var score *float64
	var kev, urgent bool
	_, err = pgx.ForEachRow(rows, []any{&id, &created, &alert, &event, &score, &kev, &vulnerability, &audience, &urgent, &security}, func() error {
		handled = append(handled, id)
		if !urgent {
			return nil
		}
		targets := []int64{audience, security}
		// A new team is no news for security.
		if audience == security || event == "transferred" {
			targets = targets[:1]
		}
		for _, target := range targets {
			key := group{audience: target, vulnerability: vulnerability}
			m := groups[key]
			if m == nil {
				about := vulnerability
				m = &message{kind: "alert", occasion: fmt.Sprintf("alert:%d:%d", id, target), audience: target, vulnerability: &about, urgency: &immediate, at: created}
				groups[key], order = m, append(order, key)
			}
			m.add(alert, event, score, kev)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, key := range order {
		if _, err = publish(ctx, tx, *groups[key]); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, "UPDATE notice SET handled_at=now() WHERE id=ANY($1)", handled)
	return err
}

// Remind repeats a critical alert that nobody took over. The clock starts when
// the alert began to wait or became critical, whichever came last. Alerts that
// are due within the same minute travel together.
func Remind(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `WITH due AS (SELECT a.id,a.vulnerability_id,a.score::float8 AS score,a.kev,w.since,(r->>'hours')::int AS hours,r->>'to' AS "to",
  s.owner_id,w.since+(r->>'hours')::int*interval '1 hour' AS at,service_audience(s.id) AS usual,(SELECT id FROM audience WHERE kind='security') AS security
  FROM alert a JOIN service s ON s.id=a.service_id
  CROSS JOIN LATERAL (SELECT min(created_at) AS since FROM notice WHERE alert_id=a.id AND urgency='immediate' AND created_at>=a.waiting_since) w
  CROSS JOIN notification_setting x CROSS JOIN LATERAL jsonb_array_elements(x.reminders) r
  WHERE a.state='open' AND a.urgency='immediate' AND a.standing<>'cleared'),
 aimed AS (SELECT due.*,"to"='owners' AND owner_id IS NOT NULL AS owners,coalesce(CASE "to"
   WHEN 'owners' THEN (SELECT id FROM audience WHERE team_id=owner_id) WHEN 'team' THEN usual
   WHEN 'management' THEN (SELECT id FROM audience g WHERE g.kind='management' AND (EXISTS(SELECT FROM audience_members(g.id,false)) OR EXISTS(SELECT FROM audience_targets(g.id,false)))) END,
  security) AS audience FROM due WHERE at<=now()+interval '1 minute' AND NOT EXISTS(SELECT FROM alert_reminder d WHERE d.alert_id=due.id AND d.since=due.since AND d.hours=due.hours)),
 ripe AS (SELECT aimed.*,min(at) OVER (PARTITION BY vulnerability_id,hours,audience,owners) AS first FROM aimed)
 SELECT id,vulnerability_id,score,kev,since,hours,audience,owners,first FROM ripe WHERE first<=now() ORDER BY hours,id`)
	if err != nil {
		return err
	}
	type entry struct {
		alert int64
		since time.Time
	}
	var order []group
	groups, entries := map[group]*message{}, map[group][]entry{}
	immediate := "immediate"
	var alert int64
	var key group
	var score *float64
	var kev bool
	var since, first time.Time
	_, err = pgx.ForEachRow(rows, []any{&alert, &key.vulnerability, &score, &kev, &since, &key.hours, &key.audience, &key.owners, &first}, func() error {
		m := groups[key]
		if m == nil {
			about, hours := key.vulnerability, key.hours
			m = &message{kind: "reminder", occasion: fmt.Sprintf("reminder:%d:%d:%d:%d", alert, since.Unix(), hours, key.audience), audience: key.audience, owners: key.owners,
				vulnerability: &about, urgency: &immediate, hours: &hours, at: first}
			groups[key], order = m, append(order, key)
		}
		m.add(alert, "waiting", score, kev)
		entries[key] = append(entries[key], entry{alert, since})
		return nil
	})
	if err != nil {
		return err
	}
	for _, key := range order {
		id, err := publish(ctx, tx, *groups[key])
		if err != nil {
			return err
		}
		if id == nil {
			continue
		}
		for _, e := range entries[key] {
			if _, err = tx.Exec(ctx, "INSERT INTO alert_reminder(alert_id,since,hours,notification_id) VALUES($1,$2,$3,$4)", e.alert, e.since, key.hours, *id); err != nil {
				return err
			}
		}
	}
	return nil
}

// Watch tells the system administrators once per outage that a source is late.
func Watch(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `SELECT s.id,s.name,coalesce(extract(epoch FROM greatest(s.last_success,s.active_since)),0)::bigint,(SELECT id FROM audience WHERE kind='system') FROM source s
 WHERE s.enabled AND coalesce(greatest(s.last_success,s.active_since),'-infinity')<now()-(s.interval_minutes+2)*interval '1 minute' ORDER BY s.id`)
	if err != nil {
		return err
	}
	var late []message
	var id, last, audience int64
	var name string
	if _, err = pgx.ForEachRow(rows, []any{&id, &name, &last, &audience}, func() error {
		late = append(late, message{kind: "source", occasion: fmt.Sprintf("source:%d:%d", id, last), audience: audience, detail: map[string]any{"sourceId": id, "name": name}})
		return nil
	}); err != nil {
		return err
	}
	for _, m := range late {
		if _, err = publish(ctx, tx, m); err != nil {
			return err
		}
	}
	return nil
}

// Backup tells the system administrators once per outage that the daily copy of
// the database is late.
func Backup(ctx context.Context, tx pgx.Tx) error {
	var last int64
	var late bool
	if err := tx.QueryRow(ctx, `SELECT extract(epoch FROM at)::bigint,at<now()-interval '26 hours' FROM (SELECT coalesce(max(started_at) FILTER (WHERE state='succeeded'),
  (SELECT min(installed_on) AT TIME ZONE 'UTC' FROM flyway_schema_history),now()) AS at FROM backup_run) b`).Scan(&last, &late); err != nil || !late {
		return err
	}
	_, err := publish(ctx, tx, message{kind: "backup", occasion: fmt.Sprintf("backup:%d", last), system: true})
	return err
}

// Matching tells the system administrators once per outage that comparisons
// fail. The outage lasts until every reported job has succeeded.
func Matching(ctx context.Context, tx pgx.Tx) error {
	var first *int64
	var known bool
	if err := tx.QueryRow(ctx, `SELECT min(id) FILTER (WHERE state='failed' AND NOT reported),coalesce(bool_or(reported),false)
 FROM job WHERE kind='match' AND state IN ('queued','running','failed') AND failures>0`).Scan(&first, &known); err != nil || first == nil {
		return err
	}
	if !known {
		if _, err := publish(ctx, tx, message{kind: "matching", occasion: fmt.Sprintf("matching:%d", *first), system: true}); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, "UPDATE job SET reported=true WHERE kind='match' AND state='failed' AND NOT reported")
	return err
}

// alarm tells the system administrators, once an hour, that a channel fails.
// It stays inside, since the channel that would carry it may be the broken one.
func alarm(ctx context.Context, tx pgx.Tx, channel string) error {
	var audience int64
	var hour time.Time
	if err := tx.QueryRow(ctx, "SELECT id,date_trunc('hour',now()) FROM audience WHERE kind='system'").Scan(&audience, &hour); err != nil {
		return err
	}
	_, err := publish(ctx, tx, message{kind: "channel", occasion: fmt.Sprintf("channel:%s:%d", channel, hour.Unix()), audience: audience,
		detail: map[string]any{"channel": channel}, inside: true})
	return err
}

// schedule is the part of the settings that decides when digests appear.
type schedule struct {
	TimeZone  string `json:"timeZone"`
	DailyAt   string `json:"dailyAt"`
	WeeklyAt  string `json:"weeklyAt"`
	WeeklyDay int    `json:"weeklyDay"`
}

// next returns the first local time after the given moment, on one weekday or,
// below zero, on any day. A clock change never skips or repeats a digest.
func next(after time.Time, zone, at string, weekday int) (time.Time, error) {
	loc, err := time.LoadLocation(zone)
	if err != nil {
		return time.Time{}, err
	}
	clock, err := time.Parse("15:04", at)
	if err != nil {
		return time.Time{}, err
	}
	local := after.In(loc)
	for day := 0; ; day++ {
		t := time.Date(local.Year(), local.Month(), local.Day()+day, clock.Hour(), clock.Minute(), 0, 0, loc)
		if t.After(after) && (weekday < 0 || int(t.Weekday()) == weekday) {
			return t, nil
		}
	}
}

// Digest issues the daily and weekly overview when their time has come. After
// an outage, one digest covers the whole gap.
func Digest(ctx context.Context, tx pgx.Tx) error {
	var s schedule
	var now time.Time
	var due, last [2]*time.Time
	err := tx.QueryRow(ctx, `SELECT time_zone,daily_at,weekly_at,weekly_day,next_daily,next_weekly,last_daily,last_weekly,now() FROM notification_setting FOR UPDATE`).
		Scan(&s.TimeZone, &s.DailyAt, &s.WeeklyAt, &s.WeeklyDay, &due[0], &due[1], &last[0], &last[1], &now)
	if err != nil {
		return err
	}
	for i, kind := range []string{"daily", "weekly"} {
		at, weekday, span := s.DailyAt, -1, 24*time.Hour
		if kind == "weekly" {
			at, weekday, span = s.WeeklyAt, s.WeeklyDay, 7*24*time.Hour
		}
		if due[i] != nil && due[i].After(now) {
			continue
		}
		if due[i] != nil {
			since := now.Add(-span)
			if last[i] != nil {
				since = *last[i]
			}
			if err = digest(ctx, tx, kind, *due[i], since, now); err != nil {
				return err
			}
			last[i] = &now
		}
		following, err := next(now, s.TimeZone, at, weekday)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, "UPDATE notification_setting SET next_"+kind+"=$1,last_"+kind+"=$2", following, last[i]); err != nil {
			return err
		}
	}
	return nil
}

// digest reaches every audience with alerts to follow, or all when the period
// brought major public news. Its content depends on who opens it.
func digest(ctx context.Context, tx pgx.Tx, kind string, due, since, until time.Time) error {
	rows, err := tx.Query(ctx, `WITH owned AS (SELECT s.id,service_audience(s.id) AS audience FROM service s WHERE s.disabled_at IS NULL),
 audiences AS (SELECT audience FROM owned UNION SELECT id FROM audience WHERE kind='security'),
 busy AS (SELECT DISTINCT o.audience FROM alert a JOIN owned o ON o.id=a.service_id WHERE a.closed_at IS NULL OR a.closed_at>=$1),
 news AS (SELECT EXISTS(`+headlines+`) AS any)
 SELECT x.audience FROM audiences x,news,audience a WHERE a.id=x.audience AND (news.any OR x.audience IN (SELECT audience FROM busy) OR a.kind='security' AND EXISTS(SELECT FROM busy)) ORDER BY 1`, since, until)
	if err != nil {
		return err
	}
	audiences, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	for _, audience := range audiences {
		if _, err = publish(ctx, tx, message{kind: kind, occasion: fmt.Sprintf("%s:%d:%d", kind, due.Unix(), audience), audience: audience, since: &since, until: &until, at: due}); err != nil {
			return err
		}
	}
	return nil
}

// headlines selects vulnerabilities that became known as exploited or critical
// within a period. Scores often follow days after the publication, so the change
// counts and not the date of the advisory. Only the first load of a new source
// goes by that date, or its whole archive would be news. The revisions of the
// period decide, which keeps an old digest as it was.
const headlines = `SELECT v.id,v.key,max(r.title) AS title,bool_or(d.kind='kev') AS kev,max(w.base)::float8 AS score
 FROM document_revision r JOIN document d ON d.id=r.document_id
 JOIN (SELECT id,EXISTS(SELECT FROM document o JOIN document_revision q ON q.document_id=o.id WHERE o.source_id=source.id AND q.fetched_at<$1) AS known FROM source WHERE trust<>'C' OFFSET 0) s ON s.id=d.source_id
 JOIN document_vulnerability l ON l.document_id=d.id JOIN vulnerability v ON v.id=l.vulnerability_id
 LEFT JOIN score_revision w ON w.revision_id=r.id AND w.cvss<>'2.0'
 WHERE r.fetched_at>=$1 AND r.fetched_at<$2 AND NOT r.withdrawn AND (d.kind='kev' OR w.base>=9.0) AND (s.known OR coalesce(r.published_at,r.fetched_at)>=$1)
  AND NOT EXISTS(SELECT FROM document_revision n WHERE n.document_id=d.id AND n.id>r.id AND n.fetched_at<$2)
  AND NOT EXISTS(SELECT FROM document_vulnerability m JOIN document o ON o.id=m.document_id JOIN source t ON t.id=o.source_id AND t.trust<>'C' JOIN document_revision p ON p.document_id=o.id AND p.fetched_at<$1
   LEFT JOIN score_revision q ON q.revision_id=p.id AND q.cvss<>'2.0' WHERE m.vulnerability_id=v.id AND CASE WHEN d.kind='kev' THEN o.kind='kev' ELSE q.base>=9.0 END) GROUP BY v.id`
