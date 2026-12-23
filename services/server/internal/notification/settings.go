package notification

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/identity"
)

func settings(c *identity.Call) (any, error) {
	var out map[string]any
	err := c.Row(`SELECT jsonb_build_object('version',version,'mail',mail,'slackCredentialId',slack_credential_id,'timeZone',time_zone,'dailyAt',daily_at,'weeklyAt',weekly_at,
 'weeklyDay',weekly_day,'nextDaily',next_daily,'nextWeekly',next_weekly,'reminders',reminders) FROM notification_setting`).Scan(&out)
	return out, err
}

type reminder struct {
	Hours int    `json:"hours"`
	To    string `json:"to"`
}

var (
	hostname = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	// A channel or a person, as Slack numbers them.
	slackTarget = regexp.MustCompile(`^[CGDU][A-Z0-9]{2,30}$`)
)

func (m mailServer) valid() bool {
	return hostname.MatchString(m.Host) && m.Port > 0 && m.Port < 65536 && identity.ValidAddress(m.Sender) && len(m.Username) <= 254 &&
		(m.Username == "") == (m.CredentialID == nil) && slices.Contains([]string{"starttls", "tls", "none"}, m.Security) &&
		// A password never crosses the network in the clear.
		(m.Security != "none" || m.Username == "")
}

func changeSettings(c *identity.Call) (any, error) {
	var in struct {
		Version           int64
		Mail              *mailServer
		SlackCredentialID *int64
		schedule
		Reminders []reminder
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if in.Mail != nil && !in.Mail.valid() || in.TimeZone == "" || in.TimeZone == "Local" || in.WeeklyDay < 0 || in.WeeklyDay > 6 || in.Reminders == nil || len(in.Reminders) > 6 {
		return nil, identity.Invalid
	}
	for i, r := range in.Reminders {
		if r.Hours < 1 || r.Hours > 720 || i > 0 && r.Hours <= in.Reminders[i-1].Hours || !slices.Contains([]string{"owners", "team", "security", "management"}, r.To) {
			return nil, identity.Invalid
		}
	}
	now := time.Now()
	daily, err := next(now, in.TimeZone, in.DailyAt, -1)
	if err != nil {
		return nil, identity.Invalid
	}
	weekly, err := next(now, in.TimeZone, in.WeeklyAt, in.WeeklyDay)
	if err != nil {
		return nil, identity.Invalid
	}
	usable := func(id *int64, kind string) (ok bool, err error) {
		err = c.Row("SELECT $1::bigint IS NULL OR EXISTS(SELECT FROM integration_credential WHERE id=$1 AND kind=$2 AND revoked_at IS NULL)", id, kind).Scan(&ok)
		return ok, err
	}
	credential := (*int64)(nil)
	if in.Mail != nil {
		credential = in.Mail.CredentialID
	}
	mailOK, err := usable(credential, "smtp")
	if err != nil {
		return nil, err
	}
	slackOK, err := usable(in.SlackCredentialID, "slack")
	if err != nil {
		return nil, err
	}
	if !mailOK || !slackOK {
		return nil, identity.Invalid
	}
	// A digest that is due right now keeps its time, unless the time changed.
	tag, err := c.Tx.Exec(c, `UPDATE notification_setting SET version=version+1,mail=$2,slack_credential_id=$3,time_zone=$4,daily_at=$5,weekly_at=$6,weekly_day=$7,reminders=$8,
 next_daily=CASE WHEN next_daily IS NOT NULL AND (time_zone,daily_at)=($4,$5) THEN next_daily ELSE $9 END,
 next_weekly=CASE WHEN next_weekly IS NOT NULL AND (time_zone,weekly_at,weekly_day)=($4,$6,$7) THEN next_weekly ELSE $10 END WHERE version=$1`,
		in.Version, in.Mail, in.SlackCredentialID, in.TimeZone, in.DailyAt, in.WeeklyAt, in.WeeklyDay, in.Reminders, daily, weekly)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, identity.Conflict
	}
	return c.Changed("notification.settings", 1)
}

// test sends one harmless message through a channel and records it like any
// other delivery.
func test(c *identity.Call) (any, error) {
	var in struct{ Channel, Target string }
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	in.Target = strings.TrimSpace(in.Target)
	if in.Channel == "mail" && !identity.ValidAddress(in.Target) || in.Channel == "slack" && !slackTarget.MatchString(in.Target) || in.Channel != "mail" && in.Channel != "slack" {
		return nil, identity.Invalid
	}
	var on bool
	if err := c.Row("SELECT CASE WHEN $1='mail' THEN mail IS NOT NULL ELSE slack_credential_id IS NOT NULL END FROM notification_setting", in.Channel).Scan(&on); err != nil {
		return nil, err
	}
	if !on {
		return nil, identity.Problem{Status: 409, Code: "channel_off", Message: "請先儲存並啟用這個管道。"}
	}
	var id int64
	err := c.Row(`WITH n AS (INSERT INTO notification(kind,occasion,audience_id) SELECT 'test','test:'||gen_random_uuid(),id FROM audience WHERE kind='system' RETURNING id)
 INSERT INTO delivery(notification_id,channel,target,started_by) SELECT id,$1,$2,$3 FROM n RETURNING id`, in.Channel, in.Target, c.AccountID).Scan(&id)
	if err != nil {
		return nil, err
	}
	return c.Changed("notification.test", id)
}

// manageable lists the audiences that the caller may change. Owners decide for
// their teams and services, security for itself, for services without an owner
// and for management.
const manageable = `SELECT a.*,t.name AS team,s.name AS service FROM audience a LEFT JOIN team t ON t.id=a.team_id LEFT JOIN service s ON s.id=a.service_id
 WHERE CASE a.kind WHEN 'team' THEN EXISTS(SELECT FROM membership m WHERE m.team_id=a.team_id AND m.account_id=$1 AND m.role='team_owner')
  WHEN 'service' THEN a.active AND EXISTS(SELECT FROM visible_services($1) v WHERE v.id=a.service_id AND (v.can_manage OR v.owner_id IS NULL AND v.can_deploy))
  WHEN 'system' THEN $2 ELSE $3 END`

const policyItem = `jsonb_build_object('scope',a.kind,'id',coalesce(a.team_id,a.service_id,1),'name',coalesce(a.team,a.service),'version',a.version,'mail',a.mail,'mailboxes',a.mailboxes,
 'slackChannel',a.slack_channel,'popups',a.popups,'people',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',p.id,'name',p.name) ORDER BY p.name),'[]') FROM audience_members(a.id,false) m JOIN account p ON p.id=m.account_id),
 'channels',(SELECT jsonb_build_object('mail',mail IS NOT NULL,'slack',slack_credential_id IS NOT NULL) FROM notification_setting))`

func policies(c *identity.Call) (any, error) {
	if err := ensureTeams(c); err != nil {
		return nil, err
	}
	return c.Page("SELECT a.id,"+policyItem+" FROM ("+manageable+") a", c.AccountID, c.Has("system_admin"), c.Has("security_admin"))
}

func ensureTeams(c *identity.Call) error {
	_, err := c.Tx.Exec(c, "INSERT INTO audience(kind,team_id) SELECT 'team',id FROM team ON CONFLICT DO NOTHING")
	return err
}

// authorize finds the audience that a path names. A service that follows its
// team has no audience yet.
func authorize(c *identity.Call) (scope string, audience *int64, err error) {
	scope = c.Req.PathValue("scope")
	if err = ensureTeams(c); err != nil {
		return scope, nil, err
	}
	allowed := false
	switch scope {
	case "team":
		err = c.Row("SELECT EXISTS(SELECT FROM membership WHERE team_id=t.id AND account_id=$2 AND role='team_owner') FROM team t WHERE t.id=$1", c.ID(), c.AccountID).Scan(&allowed)
	case "service", "":
		scope = "service"
		err = c.Row("SELECT can_manage OR owner_id IS NULL AND can_deploy FROM visible_services($2) WHERE id=$1", c.ID(), c.AccountID).Scan(&allowed)
	case "security", "management":
		allowed = c.Has("security_admin")
	case "system":
		allowed = c.Has("system_admin")
	default:
		return scope, nil, identity.Missing
	}
	if err != nil {
		return scope, nil, err
	}
	if !allowed {
		return scope, nil, identity.Forbidden
	}
	if scope != "team" && scope != "service" && c.ID() != 1 {
		return scope, nil, identity.Missing
	}
	err = c.Row("SELECT id FROM audience WHERE kind=$1 AND ($1='team' AND team_id=$2 OR $1='service' AND service_id=$2 OR $1 NOT IN ('team','service')) FOR NO KEY UPDATE", scope, c.ID()).Scan(&audience)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return scope, audience, err
}

// policy shows the setting in effect, with the people one can choose from.
func policy(c *identity.Call) (any, error) {
	scope, audience, err := authorize(c)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.Row(`SELECT `+policyItem+`||jsonb_build_object('scope',$1::text,'id',$2::bigint,'inherited',a.kind<>$1,'name',CASE WHEN $1='service' THEN (SELECT name FROM service WHERE id=$2) ELSE a.team END,
 'version',coalesce((SELECT version FROM audience WHERE id=$3),0),
 'candidates',CASE WHEN $1='service' THEN (SELECT coalesce(jsonb_agg(jsonb_build_object('id',p.id,'name',p.name) ORDER BY p.name),'[]') FROM account p WHERE p.enabled AND EXISTS(SELECT FROM visible_services(p.id) v WHERE v.id=$2))
  WHEN $1='management' THEN (SELECT coalesce(jsonb_agg(jsonb_build_object('id',id,'name',name) ORDER BY name),'[]') FROM account WHERE enabled) ELSE '[]' END)
 FROM (SELECT a.*,t.name AS team,s.name AS service FROM audience a LEFT JOIN team t ON t.id=a.team_id LEFT JOIN service s ON s.id=a.service_id
  WHERE a.id=CASE WHEN $1='service' THEN service_audience($2) ELSE $3 END) a`, scope, c.ID(), audience).Scan(&out)
	return out, err
}

func changePolicy(c *identity.Call) (any, error) {
	var in struct {
		Version      int64
		Accounts     []int64
		Mail         *bool
		Mailboxes    []string
		SlackChannel *string
		Popups       *bool
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	scope, audience, err := authorize(c)
	if err != nil {
		return nil, err
	}
	if in.Mail == nil || in.Popups == nil || in.Mailboxes == nil || len(in.Mailboxes) > 20 || len(in.Accounts) > 200 || in.SlackChannel != nil && !slackTarget.MatchString(*in.SlackChannel) {
		return nil, identity.Invalid
	}
	for i, box := range in.Mailboxes {
		in.Mailboxes[i] = strings.ToLower(strings.TrimSpace(box))
		if !identity.ValidAddress(in.Mailboxes[i]) {
			return nil, identity.Invalid
		}
	}
	slices.Sort(in.Mailboxes)
	in.Mailboxes = slices.Compact(in.Mailboxes)
	slices.Sort(in.Accounts)
	in.Accounts = append([]int64{}, slices.Compact(in.Accounts)...)
	chosen := scope == "service" || scope == "management"
	if !chosen && len(in.Accounts) > 0 {
		return nil, identity.Invalid
	}
	var known int
	if err = c.Row(`SELECT count(*) FROM account p WHERE p.id=ANY($1) AND p.enabled AND ($2<>'service' OR EXISTS(SELECT FROM visible_services(p.id) v WHERE v.id=$3))`, in.Accounts, scope, c.ID()).Scan(&known); err != nil {
		return nil, err
	}
	if known != len(in.Accounts) {
		return nil, identity.Invalid
	}
	// A service with nobody to tell would go silent without anyone noticing.
	if scope == "service" && len(in.Accounts) == 0 {
		return nil, identity.Problem{Status: 422, Code: "nobody", Message: "請至少選擇一位可查看此服務的收件人。"}
	}
	var id int64
	if audience == nil {
		if in.Version != 0 {
			return nil, identity.Conflict
		}
		err = c.Row("INSERT INTO audience(kind,service_id) VALUES('service',$1) RETURNING id", c.ID()).Scan(&id)
	} else {
		err = c.Row("SELECT id FROM audience WHERE id=$1 AND version=$2", *audience, in.Version).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			err = identity.Conflict
		}
	}
	if err != nil {
		return nil, err
	}
	if _, err = c.Tx.Exec(c, "UPDATE audience SET version=version+1,active=true,accounts=$2,mail=$3,mailboxes=$4,slack_channel=$5,popups=$6 WHERE id=$1",
		id, in.Accounts, *in.Mail, in.Mailboxes, in.SlackChannel, *in.Popups); err != nil {
		return nil, err
	}
	return map[string]int64{"id": c.ID()}, c.Audit("notification.policy", fmt.Sprintf("%s:%d", scope, c.ID()), "success")
}

// inherit returns a service to the setting of its team.
func inherit(c *identity.Call) (any, error) {
	var in struct{ Version int64 }
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	_, audience, err := authorize(c)
	if err != nil {
		return nil, err
	}
	tag, err := c.Tx.Exec(c, "UPDATE audience SET active=false,version=version+1 WHERE id=$1 AND version=$2 AND active", audience, in.Version)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, identity.Conflict
	}
	return map[string]int64{"id": c.ID()}, c.Audit("notification.inherit", fmt.Sprintf("service:%d", c.ID()), "success")
}

// The administrator of the system sees where a message went and why it failed,
// but not which services it concerns.
const deliveryItem = `jsonb_build_object('id',d.id,'version',d.version,'notificationId',n.id,'kind',n.kind,'vulnerability',v.key,'channel',d.channel,'target',d.target,'state',d.state,
 'attempts',(SELECT count(*) FROM delivery_attempt WHERE delivery_id=d.id),'nextAt',d.next_at,'error',d.error,'receipt',d.receipt,'createdAt',d.created_at,'finishedAt',d.finished_at)`

const deliveryTables = " FROM delivery d JOIN notification n ON n.id=d.notification_id LEFT JOIN vulnerability v ON v.id=n.vulnerability_id "

func deliveries(c *identity.Call) (any, error) {
	q := c.Req.URL.Query()
	return c.Newest("SELECT id FROM delivery WHERE ($1='' OR state=$1 OR $1='problem' AND state IN ('failed','unknown')) AND ($2='' OR channel=$2)",
		"SELECT "+deliveryItem+deliveryTables+"WHERE d.id=batch.id", q.Get("state"), q.Get("channel"))
}

func delivery(c *identity.Call) (any, error) {
	var out map[string]any
	err := c.Row("SELECT "+deliveryItem+`||jsonb_build_object('tries',(SELECT coalesce(jsonb_agg(jsonb_build_object('number',t.number,'startedAt',t.started_at,'finishedAt',t.finished_at,
 'result',t.result,'error',t.error,'startedBy',p.name) ORDER BY t.number),'[]') FROM delivery_attempt t LEFT JOIN account p ON p.id=t.account_id WHERE t.delivery_id=d.id))`+
		deliveryTables+"WHERE d.id=$1", c.ID()).Scan(&out)
	return out, err
}

// retry starts one delivery again. Other channels of the same notification are
// not touched.
func retry(c *identity.Call) (any, error) {
	var in struct{ Version int64 }
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	var version int64
	var state string
	if err := c.Row("SELECT version,state FROM delivery WHERE id=$1 FOR UPDATE", c.ID()).Scan(&version, &state); err != nil {
		return nil, err
	}
	if version != in.Version || !slices.Contains([]string{"failed", "unknown", "skipped"}, state) {
		return nil, identity.Conflict
	}
	if _, err := c.Tx.Exec(c, "UPDATE delivery SET state='pending',version=version+1,tries=0,next_at=now(),started_by=$2,finished_at=NULL WHERE id=$1", c.ID(), c.AccountID); err != nil {
		return nil, err
	}
	return c.Changed("delivery.retry", c.ID())
}
