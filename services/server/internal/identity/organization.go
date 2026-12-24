package identity

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
)

// RegisterOrganization adds what keeps teams, projects and services in step
// with the company. Nothing is ever deleted.
func RegisterOrganization(m *http.ServeMux, s *Server) {
	route := func(method, path, access string, fn Action) { s.Route(m, method, path, access, bodyLimit, fn) }
	route("GET", "teams/options", "member", teamOptions)
	route("GET", "organization/{kind}", "member", organization)
	for _, u := range []struct{ kind, access string }{{"team", "system"}, {"project", "member"}, {"service", "member"}} {
		route("PUT", u.kind+"s/{id}", u.access, rename(u.kind))
		route("PUT", u.kind+"s/{id}/state", u.access, changeState(u.kind))
		if u.kind != "team" {
			route("POST", u.kind+"s/{id}/transfer", u.access, transfer(u.kind))
		}
	}
}

var disabled = Problem{409, "disabled", "項目已停用，請先重新啟用。"}

// active keeps a team, project or service from being disabled before the
// caller's transaction ends, and fails when it already is.
func (c *Call) active(kind string, id int64) error {
	err := c.Row("SELECT id FROM "+kind+" WHERE id=$1 AND disabled_at IS NULL FOR KEY SHARE", id).Scan(new(int64))
	if errors.Is(err, pgx.ErrNoRows) {
		return disabled
	}
	return err
}

// ActiveService belongs before anything new is stored for a service.
func (c *Call) ActiveService(id int64) error { return c.active("service", id) }

// Owners choose among all teams, so they learn the names and nothing else.
func teamOptions(c *Call) (any, error) {
	var allowed bool
	if err := c.Row("SELECT $2 OR EXISTS(SELECT FROM membership WHERE account_id=$1 AND role='team_owner')", c.AccountID, len(c.roles) > 0).Scan(&allowed); err != nil {
		return nil, err
	}
	if !allowed {
		return nil, Forbidden
	}
	return c.Page("SELECT id,jsonb_build_object('id',id,'name',name) FROM team WHERE disabled_at IS NULL")
}

const owned = "(SELECT team_id FROM membership WHERE account_id=$1 AND role='team_owner')"

var holdings = map[string]string{
	"teams":    "SELECT id,name,version,disabled_at,NULL::bigint AS team,NULL::bigint AS project,$2::boolean AS owned FROM team WHERE $1::bigint>0",
	"projects": "SELECT id,name,version,disabled_at,team_id,NULL::bigint,team_id IN " + owned + " FROM project",
	"services": "SELECT id,name,version,disabled_at,owner_id,project_id,coalesce(owner_id IN " + owned + ",false) FROM service",
}

// organization lists what the caller may maintain, disabled items included.
// The system administrator hands over any of them and learns no risk.
func organization(c *Call) (any, error) {
	query, known := holdings[c.Req.PathValue("kind")]
	if !known {
		return nil, Missing
	}
	q := c.Req.URL.Query()
	return c.Ordered(`SELECT h.*,row_number() OVER (ORDER BY lower(name) COLLATE "C",id) AS place FROM (`+query+`) h(id,name,version,disabled_at,team,project,owned)
 WHERE ($2::boolean OR owned) AND (disabled_at IS NOT NULL)=$3 AND strpos(lower(name),lower($4))>0`,
		`SELECT jsonb_build_object('id',batch.id,'name',batch.name,'version',batch.version,'disabledAt',batch.disabled_at,'canManage',batch.owned,
 'team',(SELECT jsonb_build_object('id',id,'name',name) FROM team WHERE id=batch.team),'project',(SELECT jsonb_build_object('id',id,'name',name) FROM project WHERE id=batch.project))`,
		c.AccountID, c.Has("system_admin"), q.Get("state") == "disabled", strings.TrimSpace(q.Get("q")))
}

type claimed struct {
	team     *int64
	disabled bool
}

var teamOf = map[string]string{"project": "team_id", "service": "owner_id"}

// claim locks an item for a change by an owner of its team, or by the system
// administrator where admin allows it. The lock comes before the change, since
// active does not wait for an update alone.
func (c *Call) claim(kind string, version int64, admin bool) (x claimed, err error) {
	var current int64
	var owns bool
	team := "NULL::bigint"
	if kind != "team" {
		team = "x." + teamOf[kind]
	}
	err = c.Row(`SELECT version,`+team+`,disabled_at IS NOT NULL,EXISTS(SELECT FROM membership m WHERE m.team_id=`+team+` AND m.account_id=$2 AND m.role='team_owner')
 FROM `+kind+` x WHERE id=$1 FOR UPDATE`, c.ID(), c.AccountID).Scan(&current, &x.team, &x.disabled, &owns)
	if err != nil {
		return x, err
	}
	if !owns && !(admin && c.Has("system_admin")) {
		// Whoever cannot see the item must not learn that it exists.
		if kind == "service" {
			err = c.Manage()
		} else {
			_, err = project(c)
		}
		if err == nil {
			err = Forbidden
		}
		return x, err
	}
	if current != version {
		err = Conflict
	}
	return x, err
}

func rename(kind string) Action {
	return func(c *Call) (any, error) {
		var in struct {
			Version int64
			Name    string
		}
		if err := c.Read(&in); err != nil {
			return nil, err
		}
		if !ValidName(in.Name) {
			return nil, Invalid
		}
		x, err := c.claim(kind, in.Version, kind == "team")
		if err != nil {
			return nil, err
		}
		if x.disabled {
			return nil, disabled
		}
		if _, err = c.Tx.Exec(c, "UPDATE "+kind+" SET name=$2,version=version+1 WHERE id=$1", c.ID(), in.Name); err != nil {
			return nil, err
		}
		return c.Changed(kind+".rename", c.ID())
	}
}

// transfer gives a project or a service to another team. A project does not
// take its services along.
func transfer(kind string) Action {
	return func(c *Call) (any, error) {
		var in struct{ Version, TeamID int64 }
		if err := c.Read(&in); err != nil {
			return nil, err
		}
		if in.TeamID <= 0 {
			return nil, Invalid
		}
		// Teams are locked before services wherever both are needed.
		target := c.active("team", in.TeamID)
		if target != nil && !errors.Is(target, disabled) {
			return nil, target
		}
		x, err := c.claim(kind, in.Version, true)
		if err != nil {
			return nil, err
		}
		if x.disabled {
			return nil, disabled
		}
		if target != nil || x.team != nil && *x.team == in.TeamID {
			return nil, Problem{422, "target_team", "請選擇另一個啟用中的團隊。"}
		}
		if !c.Has("system_admin") {
			if err = c.owner(in.TeamID); err != nil {
				return nil, Problem{403, "not_target_owner", "須同時是目的團隊的負責人，或由系統管理者移轉。"}
			}
		}
		if _, err = c.Tx.Exec(c, "UPDATE "+kind+" SET "+teamOf[kind]+"=$2,version=version+1 WHERE id=$1", c.ID(), in.TeamID); err != nil {
			return nil, err
		}
		if kind == "service" {
			if err = c.handOver(in.TeamID); err != nil {
				return nil, err
			}
		}
		from := int64(0)
		if x.team != nil {
			from = *x.team
		}
		return map[string]int64{"id": c.ID()}, c.Audit(kind+".transfer", fmt.Sprintf("%d:%d>%d", c.ID(), from, in.TeamID), "success")
	}
}

func (c *Call) handOver(team int64) error {
	if _, err := c.Tx.Exec(c, "DELETE FROM service_grant WHERE service_id=$1 AND team_id=$2", c.ID(), team); err != nil {
		return err
	}
	// Mailboxes and channels of the former team must not outlive its access, not
	// even for messages that already wait.
	if _, err := c.Tx.Exec(c, "UPDATE audience SET active=false,version=version+1,accounts='{}',mailboxes='{}',slack_channel=NULL WHERE service_id=$1", c.ID()); err != nil {
		return err
	}
	return c.release([]int64{c.ID()}, true)
}

// release takes unfinished alerts from people who may no longer work on them.
// They wait for somebody again, unless nothing is left to do before a term ends
// or the repair is verified. Reminders count from a notice, so every critical
// alert that waits again gets one, and with all set the others get one too.
func (c *Call) release(services []int64, all bool) error {
	if _, err := c.Tx.Exec(c, `WITH held AS MATERIALIZED (SELECT id,service_id,assignee_id,state,state='accepted' OR standing='cleared' AS rests FROM alert
  WHERE service_id=ANY($1) AND closed_at IS NULL AND assignee_id IS NOT NULL),
 able AS MATERIALIZED (SELECT p.id AS account,s.id AS service FROM (SELECT DISTINCT assignee_id AS id FROM held) p CROSS JOIN LATERAL visible_services(p.id) s WHERE s.can_work),
 freed AS (UPDATE alert a SET assignee_id=NULL,version=version+1,state=CASE WHEN h.rests THEN a.state ELSE 'open' END,
   waiting_since=CASE WHEN h.rests THEN a.waiting_since ELSE coalesce(a.waiting_since,now()) END
  FROM held h WHERE a.id=h.id AND NOT EXISTS(SELECT FROM able WHERE account=h.assignee_id AND service=h.service_id) RETURNING a.id,a.state,h.state AS before,h.assignee_id),
 ended AS (UPDATE risk_request SET decision='withdrawn',decided_at=now() WHERE decision IS NULL AND alert_id IN (SELECT id FROM freed WHERE state='open'))
 INSERT INTO alert_activity(alert_id,action,from_state,to_state,account_id,detail)
 SELECT f.id,'released',CASE WHEN before<>state THEN before END,CASE WHEN before<>state THEN state END,$2,jsonb_build_object('assignee',p.name) FROM freed f JOIN account p ON p.id=f.assignee_id`,
		services, c.AccountID); err != nil {
		return err
	}
	_, err := c.Tx.Exec(c, `INSERT INTO notice(alert_id,event,urgency,score,kev) SELECT id,'transferred',urgency,score,kev FROM alert
 WHERE service_id=ANY($1) AND closed_at IS NULL AND urgency='immediate' AND state<>'accepted' AND standing<>'cleared' AND ($2 OR waiting_since=now())`, services, all)
	return err
}

func changeState(kind string) Action {
	return func(c *Call) (any, error) {
		var in struct {
			Version int64
			Enabled *bool
		}
		if err := c.Read(&in); err != nil {
			return nil, err
		}
		if in.Enabled == nil {
			return nil, Invalid
		}
		x, err := c.claim(kind, in.Version, kind == "team")
		if err != nil {
			return nil, err
		}
		if x.disabled != *in.Enabled {
			return nil, Conflict
		}
		change, action, value := c.disable, ".disable", "now()"
		if *in.Enabled {
			change, action, value = c.enable, ".enable", "NULL"
		}
		if err = change(kind, x); err != nil {
			return nil, err
		}
		if _, err = c.Tx.Exec(c, "UPDATE "+kind+" SET version=version+1,disabled_at="+value+" WHERE id=$1", c.ID()); err != nil {
			return nil, err
		}
		return c.Changed(kind+action, c.ID())
	}
}

// disable refuses while something still depends on the item. The versions are
// those that production may still execute, as the service list shows them.
func (c *Call) disable(kind string, _ claimed) error {
	refuse := map[string][]struct{ code, query, message string }{
		"service": {{"open_alerts", "SELECT nullif(count(*),0)::text FROM alert WHERE service_id=$1 AND closed_at IS NULL", "服務仍有 %s 筆未結告警，請先處理並結案。"},
			{"still_deployed", "SELECT string_agg(DISTINCT d.build_name,'、') FROM environment e JOIN deployed_version d ON d.environment_id=e.id WHERE e.service_id=$1 AND e.production",
				"正式環境仍可能運行建置 %s，請先以完整部署快照確認已停止運行。"}},
		"project": {{"active_services", "SELECT nullif(count(*),0)::text FROM service WHERE project_id=$1 AND disabled_at IS NULL", "專案仍有 %s 個啟用中的服務，請先停用。"}},
		"team": {{"active_projects", "SELECT nullif(count(*),0)::text FROM project WHERE team_id=$1 AND disabled_at IS NULL", "團隊仍有 %s 個啟用中的專案，請先移轉或停用。"},
			{"active_services", "SELECT nullif(count(*),0)::text FROM service WHERE owner_id=$1 AND disabled_at IS NULL", "團隊仍有 %s 個啟用中的服務，請先移轉或停用。"}},
	}
	for _, r := range refuse[kind] {
		var left *string
		if err := c.Row(r.query, c.ID()).Scan(&left); err != nil {
			return err
		}
		if left != nil {
			return Problem{409, r.code, fmt.Sprintf(r.message, *left)}
		}
	}
	if kind != "team" {
		return nil
	}
	// Helping other teams ends too. It takes a new grant to start again.
	rows, err := c.Tx.Query(c, `WITH g AS (DELETE FROM service_grant WHERE team_id=$1 RETURNING service_id)
 UPDATE service SET version=version+1 WHERE id IN (SELECT service_id FROM g) RETURNING id`, c.ID())
	if err != nil {
		return err
	}
	helped, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	for _, id := range helped {
		if _, err = c.Changed("service.grants", id); err != nil {
			return err
		}
	}
	return c.release(helped, false)
}

func (c *Call) enable(kind string, x claimed) error {
	if x.team != nil {
		if err := c.active("team", *x.team); errors.Is(err, disabled) {
			return Problem{409, "team_disabled", "所屬團隊已停用，請先重新啟用團隊。"}
		} else if err != nil {
			return err
		}
	}
	switch kind {
	case "team":
		// What happened in between is no news for the lists of the team.
		_, err := c.Tx.Exec(c, "UPDATE watchlist SET starts_at=now() WHERE team_id=$1", c.ID())
		return err
	case "service":
		var parent int64
		if err := c.Row("SELECT project_id FROM service WHERE id=$1", c.ID()).Scan(&parent); err != nil {
			return err
		}
		if err := c.active("project", parent); errors.Is(err, disabled) {
			return Problem{409, "project_disabled", "所屬專案已停用，請先重新啟用專案。"}
		} else if err != nil {
			return err
		}
		// Advisories went by unnoticed, so no former comparison counts.
		_, err := c.Tx.Exec(c, `WITH r AS (UPDATE sbom_revision r SET matched_at=NULL FROM build b WHERE b.revision_id=r.id AND b.service_id=$1 RETURNING r.id)
 INSERT INTO job(kind,service_id,payload) SELECT 'match',$1,jsonb_build_object('revision',id) FROM r`, c.ID())
		return err
	}
	return nil
}
