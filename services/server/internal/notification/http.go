package notification

import (
	"net/http"
	"slices"
	"time"

	"pointer/server/internal/alerts"
	"pointer/server/internal/identity"
	"pointer/server/internal/intelligence"
)

// Register adds the notification center, its settings and the deliveries.
func Register(m *http.ServeMux, auth *identity.Server) {
	auth.Route(m, "GET", "notifications", "member", 0, list)
	auth.Route(m, "GET", "notifications/status", "member", 0, status)
	auth.Route(m, "PUT", "notifications/read", "member", 1<<10, readAll)
	auth.Route(m, "POST", "notifications/popups", "member", 1<<10, popups)
	auth.Route(m, "GET", "notifications/{id}", "member", 0, detail)
	auth.Route(m, "PUT", "notifications/{id}/read", "member", 1<<10, read)
	auth.Route(m, "GET", "notification-settings", "system", 0, settings)
	auth.Route(m, "PUT", "notification-settings", "system", 8<<10, changeSettings)
	auth.Route(m, "POST", "notification-settings/tests", "system", 1<<10, test)
	auth.Route(m, "GET", "notification-policies", "member", 0, policies)
	auth.Route(m, "GET", "notification-policies/{scope}/{id}", "member", 0, policy)
	auth.Route(m, "PUT", "notification-policies/{scope}/{id}", "member", 16<<10, changePolicy)
	auth.Route(m, "DELETE", "notification-policies/service/{id}", "member", 1<<10, inherit)
	auth.Route(m, "GET", "deliveries", "system", 0, deliveries)
	auth.Route(m, "GET", "deliveries/{id}", "system", 0, delivery)
	auth.Route(m, "POST", "deliveries/{id}/retry", "system", 1<<10, retry)
}

// The parts of a notification that every reader may see. All of them are public
// or belong to the system, so popups use nothing else.
const public = `jsonb_build_object('id',n.id,'kind',n.kind,'vulnerability',CASE WHEN v.id IS NOT NULL THEN jsonb_build_object('id',v.id,'key',v.key) END,
 'urgency',n.urgency,'score',n.score,'kev',n.kev,'hours',n.hours,'since',n.since,'until',n.until,
 'source',CASE WHEN n.kind='source' THEN jsonb_build_object('id',n.detail->'sourceId','name',n.detail->'name') END,'channel',n.detail->'channel','held',n.detail->'held',
 'watchlist',CASE WHEN w.id IS NOT NULL THEN jsonb_build_object('id',w.id,'name',w.name) END,'items',CASE WHEN n.kind IN ('watch','warning') THEN n.detail->'total' END,'createdAt',n.created_at)`

const source = ` FROM notification n LEFT JOIN vulnerability v ON v.id=n.vulnerability_id LEFT JOIN watchlist w ON w.id=n.watchlist_id `

func list(c *identity.Call) (any, error) {
	q := c.Req.URL.Query()
	return c.Newest(`SELECT r.notification_id AS id FROM notification_recipient r JOIN notification n ON n.id=r.notification_id
 WHERE r.account_id=$1 AND ($2='' OR r.read_at IS NULL) AND ($3='' OR n.kind=$3)`, "SELECT "+public+`||jsonb_build_object('readAt',r.read_at,
 'alerts',(SELECT count(*) FROM notification_alert x JOIN alert a ON a.id=x.alert_id WHERE x.notification_id=n.id AND a.service_id IN (SELECT id FROM visible_services($1))))`+
		source+"JOIN notification_recipient r ON r.notification_id=n.id AND r.account_id=$1 WHERE n.id=batch.id", c.AccountID, q.Get("unread"), q.Get("kind"))
}

func status(c *identity.Call) (any, error) {
	var out map[string]any
	err := c.Row(`SELECT jsonb_build_object('unread',count(*),'popups',count(*) FILTER (WHERE r.popup AND r.shown_at IS NULL AND n.created_at>now()-interval '1 day'),'latest',max(n.id))
 FROM notification_recipient r JOIN notification n ON n.id=r.notification_id WHERE r.account_id=$1 AND r.read_at IS NULL`, c.AccountID).Scan(&out)
	return out, err
}

func readAll(c *identity.Call) (any, error) {
	var in struct{ UpTo int64 }
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	// What arrived after the reader's list was loaded stays unread.
	tag, err := c.Tx.Exec(c, "UPDATE notification_recipient SET read_at=now() WHERE account_id=$1 AND read_at IS NULL AND notification_id<=$2", c.AccountID, in.UpTo)
	return map[string]int64{"changed": tag.RowsAffected()}, err
}

func read(c *identity.Call) (any, error) {
	var in struct{ Read *bool }
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if in.Read == nil {
		return nil, identity.Invalid
	}
	var id int64
	err := c.Row(`UPDATE notification_recipient SET read_at=CASE WHEN $3 THEN coalesce(read_at,now()) END WHERE account_id=$1 AND notification_id=$2 RETURNING notification_id`,
		c.AccountID, c.ID(), *in.Read).Scan(&id)
	return map[string]int64{"id": id}, err
}

// popups hands out what no browser of this person has shown yet. Only a page
// with permission asks, so a refused popup leaves no trace of being shown.
func popups(c *identity.Call) (any, error) {
	var out map[string]any
	err := c.Row(`WITH taken AS (UPDATE notification_recipient r SET shown_at=now() FROM notification n WHERE n.id=r.notification_id AND r.account_id=$1
  AND r.popup AND r.shown_at IS NULL AND r.read_at IS NULL AND n.created_at>now()-interval '1 day' RETURNING n.id)
 SELECT jsonb_build_object('total',(SELECT count(*) FROM taken),'items',coalesce((SELECT jsonb_agg(x.item ORDER BY x.id DESC) FROM (SELECT n.id,`+public+` AS item`+source+
		`WHERE n.id IN (SELECT id FROM taken) ORDER BY n.id DESC LIMIT 3) x),'[]'))`, c.AccountID).Scan(&out)
	return out, err
}

// detail opens for the recipients and for anybody who may see one of the
// alerts, since a link can come from a shared channel. The alerts always follow
// the present access of the reader.
func detail(c *identity.Call) (any, error) {
	var out map[string]any
	var kind string
	var audience *int64
	var since, until *time.Time
	var recipient, sees bool
	err := c.Row("SELECT "+public+`||jsonb_build_object('readAt',r.read_at,'recipient',r.account_id IS NOT NULL,
 'alerts',(SELECT coalesce(jsonb_agg(`+alerts.Line+`||jsonb_build_object('event',x.event) ORDER BY s.name,a.id),'[]') FROM notification_alert x JOIN alert a ON a.id=x.alert_id`+alerts.LineTables+
		`WHERE x.notification_id=n.id AND a.service_id IN (SELECT id FROM visible_services($1)))),n.kind,n.audience_id,n.since,n.until,r.account_id IS NOT NULL,
 EXISTS(SELECT FROM notification_alert x JOIN alert a ON a.id=x.alert_id WHERE x.notification_id=n.id AND a.service_id IN (SELECT id FROM visible_services($1)))`+
		source+"LEFT JOIN notification_recipient r ON r.notification_id=n.id AND r.account_id=$1 WHERE n.id=$2", c.AccountID, c.ID()).
		Scan(&out, &kind, &audience, &since, &until, &recipient, &sees)
	if err != nil {
		return nil, err
	}
	if !recipient && !sees {
		return nil, identity.Missing
	}
	out["news"] = nil
	if slices.Contains([]string{"watch", "warning"}, kind) {
		var news map[string]any
		if err = c.Row(`SELECT jsonb_build_object(
 'vulnerabilities',(SELECT coalesce(jsonb_agg(`+intelligence.VulnerabilityItem+` ORDER BY i.id),'[]') FROM notification_item i JOIN vulnerability v ON v.id=i.vulnerability_id WHERE i.notification_id=$1),
 'articles',(SELECT coalesce(jsonb_agg(`+intelligence.ArticleItem+` ORDER BY i.id),'[]') FROM notification_item i JOIN article n ON n.id=i.document_id WHERE i.notification_id=$1))`, c.ID()).Scan(&news); err != nil {
			return nil, err
		}
		out["news"] = news
	}
	out["digest"] = nil
	if slices.Contains([]string{"daily", "weekly"}, kind) {
		if out["digest"], err = overview(c, kind == "weekly", *audience, *since, *until); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// overview fills a digest for one reader. Alerts count as unfinished when they
// were open at the end of the period, with the progress they have today.
func overview(c *identity.Call, weekly bool, audience int64, since, until time.Time) (out map[string]any, err error) {
	err = c.Row(`WITH mine AS (SELECT a.* FROM alert a JOIN visible_services($1) s ON s.id=a.service_id
  WHERE EXISTS(SELECT FROM audience g WHERE g.id=$2 AND g.kind='security') OR service_audience(s.id)=$2),
 due AS (SELECT * FROM mine WHERE opened_at<$4 AND (closed_at IS NULL OR closed_at>=$4)),
 weeks AS (SELECT $4::timestamptz-(g+1)*interval '7 days' AS "from",$4::timestamptz-g*interval '7 days' AS "to" FROM generate_series(0,7) g)
 SELECT jsonb_build_object(
  'opened',(SELECT count(*) FROM mine WHERE opened_at>=$3 AND opened_at<$4 AND state<>'promoted'),
  'closed',(SELECT count(*) FROM mine WHERE closed_at>=$3 AND closed_at<$4 AND state<>'promoted'),
  'unfinished',(SELECT count(*) FROM due),
  'states',(SELECT coalesce(jsonb_object_agg(state,n),'{}') FROM (SELECT state,count(*) AS n FROM due GROUP BY state) x),
  'fresh',(SELECT coalesce(jsonb_agg(item ORDER BY id DESC),'[]') FROM (SELECT a.id,`+alerts.Line+` AS item FROM mine a`+alerts.LineTables+`WHERE a.opened_at>=$3 AND a.opened_at<$4 AND a.urgency='daily' AND a.state<>'promoted' ORDER BY a.id DESC LIMIT 50) x),
  'pending',(SELECT coalesce(jsonb_agg(item ORDER BY rank),'[]') FROM (SELECT row_number() OVER (ORDER BY a.urgency<>'immediate',a.state<>'open',a.opened_at,a.id) AS rank,`+alerts.Line+` AS item FROM due a`+alerts.LineTables+`ORDER BY rank LIMIT 50) x),
  'expiring',(SELECT coalesce(jsonb_agg(item ORDER BY until),'[]') FROM (SELECT a.accepted_until AS until,`+alerts.Line+` AS item FROM mine a`+alerts.LineTables+`WHERE $5 AND a.state='accepted' AND a.accepted_until<$4::timestamptz+interval '14 days' ORDER BY a.accepted_until LIMIT 50) x),
  'trend',CASE WHEN $5 THEN (SELECT jsonb_agg(jsonb_build_object('from',w."from",'to',w."to",
    'opened',(SELECT count(*) FROM mine WHERE opened_at>=w."from" AND opened_at<w."to" AND state<>'promoted'),
    'closed',(SELECT count(*) FROM mine WHERE closed_at>=w."from" AND closed_at<w."to" AND state<>'promoted'),
    'unfinished',(SELECT count(*) FROM mine WHERE opened_at<w."to" AND (closed_at IS NULL OR closed_at>=w."to"))) ORDER BY w."from") FROM weeks w) ELSE '[]' END)`,
		c.AccountID, audience, since, until, weekly).Scan(&out)
	if err != nil {
		return nil, err
	}
	var news []map[string]any
	err = c.Row(`SELECT coalesce(jsonb_agg(jsonb_build_object('id',id,'key',key,'title',title,'kev',kev,'score',score) ORDER BY kev DESC,score DESC NULLS LAST,id DESC),'[]')
 FROM (SELECT * FROM (`+headlines+`) h ORDER BY kev DESC,score DESC NULLS LAST,id DESC LIMIT 10) x`, since, until).Scan(&news)
	out["news"] = news
	return out, err
}
