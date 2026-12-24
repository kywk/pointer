package identity

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

// These are links to public datasets, not local ingestion or freshness claims.
func references(c *Call) (any, error) {
	return c.Page(`SELECT id,jsonb_build_object('id',id,'name',name,'url',url) FROM (VALUES
 (1,'CVE','https://www.cve.org/'),(2,'CISA KEV','https://www.cisa.gov/known-exploited-vulnerabilities-catalog')
 ) AS refs(id,name,url)`)
}

func teams(c *Call) (any, error) {
	return c.Page(`SELECT id,jsonb_build_object('id',id,'name',name,'version',version) FROM team t
 WHERE disabled_at IS NULL AND ($2 OR EXISTS(SELECT FROM membership WHERE account_id=$1 AND team_id=t.id))`, c.AccountID, c.Has("system_admin") || c.Has("security_admin"))
}
func createTeam(c *Call) (any, error) {
	var in struct{ Name string }
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if !ValidName(in.Name) {
		return nil, Invalid
	}
	var id int64
	if err := c.Row("INSERT INTO team(name) VALUES($1) RETURNING id", in.Name).Scan(&id); err != nil {
		return nil, err
	}
	return c.Changed("team.create", id)
}
func projects(c *Call) (any, error) {
	return c.Ordered("SELECT p.id,row_number() OVER (ORDER BY lower(p.name) COLLATE \"C\",p.id) AS place FROM project p WHERE "+visibleProject,
		"SELECT "+projectItem+" FROM project p JOIN team t ON t.id=p.team_id WHERE p.id=batch.id", c.AccountID, c.Has("security_admin"))
}

func project(c *Call) (any, error) {
	var data json.RawMessage
	err := c.Row("SELECT "+projectItem+" FROM project p JOIN team t ON t.id=p.team_id WHERE p.id=$3 AND "+visibleProject,
		c.AccountID, c.Has("security_admin"), c.ID()).Scan(&data)
	return data, err
}

// A team that owns or helps with one service sees its project too, but only that
// service in it. The figures follow the same rule.
const visibleProject = `p.disabled_at IS NULL AND ($2 OR EXISTS(SELECT FROM membership WHERE account_id=$1 AND team_id=p.team_id)
 OR p.id IN (SELECT project_id FROM visible_services($1)))`

const projectItem = `jsonb_build_object('id',p.id,'name',p.name,'version',p.version,'teamId',p.team_id,'team',jsonb_build_object('id',t.id,'name',t.name),
 'services',(SELECT count(*) FROM visible_services($1) s WHERE s.project_id=p.id),
 'alerts',(SELECT ` + alertCounts + ` FROM alert a JOIN visible_services($1) s ON s.id=a.service_id WHERE s.project_id=p.id AND a.closed_at IS NULL),
 'comparison',comparison_state(ARRAY(SELECT s.id FROM visible_services($1) s WHERE s.project_id=p.id)))`

const alertCounts = `jsonb_build_object('immediate',count(*) FILTER (WHERE a.urgency='immediate'),'other',count(*) FILTER (WHERE a.urgency<>'immediate'))`

func (c *Call) owner(team int64) error {
	var role string
	err := c.Row("SELECT role FROM membership WHERE account_id=$1 AND team_id=$2", c.AccountID, team).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return Missing
	}
	if err != nil {
		return err
	}
	if role != "team_owner" {
		return Forbidden
	}
	return c.active("team", team)
}
func createProject(c *Call) (any, error) {
	var in struct {
		Name   string
		TeamID int64
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if !ValidName(in.Name) || in.TeamID <= 0 {
		return nil, Invalid
	}
	if err := c.owner(in.TeamID); err != nil {
		return nil, err
	}
	var id int64
	if err := c.Row("INSERT INTO project(name,team_id) VALUES($1,$2) RETURNING id", in.Name, in.TeamID).Scan(&id); err != nil {
		return nil, err
	}
	return c.Changed("project.create", id)
}
func createService(c *Call) (any, error) {
	var in struct {
		Name      string
		ProjectID int64
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if !ValidName(in.Name) || in.ProjectID <= 0 {
		return nil, Invalid
	}
	var id, teamID int64
	if err := c.Row("SELECT team_id FROM project WHERE id=$1", in.ProjectID).Scan(&teamID); err != nil {
		return nil, err
	}
	if err := c.owner(teamID); err != nil {
		return nil, err
	}
	if err := c.active("project", in.ProjectID); err != nil {
		return nil, err
	}
	if err := c.Row("INSERT INTO service(name,project_id,owner_id) VALUES($1,$2,$3) RETURNING id", in.Name, in.ProjectID, teamID).Scan(&id); err != nil {
		return nil, err
	}
	return c.Changed("service.create", id)
}

// Running lists what production may still execute. Null means that nobody ever
// reported a production environment. Without a comparison, no alert is no proof.
const serviceItem = `jsonb_build_object('id',s.id,'name',s.name,'projectId',s.project_id,
 'ownerId',s.owner_id,'version',s.version,'canManage',s.can_manage,'canDeploy',s.can_deploy,'canWork',s.can_work,
 'project',jsonb_build_object('id',p.id,'name',p.name),'team',CASE WHEN t.id IS NOT NULL THEN jsonb_build_object('id',t.id,'name',t.name) END,
 'alerts',(SELECT ` + alertCounts + ` FROM alert a WHERE a.service_id=s.id AND a.closed_at IS NULL),
 'assessed',c.comparison='done','comparison',c.comparison,
 'running',(SELECT coalesce(jsonb_agg(DISTINCT coalesce(b.version,d.build_name)) FILTER (WHERE d.build_name IS NOT NULL),'[]') FROM environment e LEFT JOIN deployed_version d ON d.environment_id=e.id
   LEFT JOIN build b ON b.service_id=s.id AND b.name=d.build_name WHERE e.service_id=s.id AND e.production HAVING count(*)>0))`
const serviceTables = ` FROM visible_services($1) s JOIN project p ON p.id=s.project_id LEFT JOIN team t ON t.id=s.owner_id
 CROSS JOIN LATERAL (SELECT comparison_state(ARRAY[s.id]) AS comparison) c `

func services(c *Call) (any, error) {
	q := c.Req.URL.Query()
	return c.Ordered(`SELECT id,row_number() OVER (ORDER BY lower(name) COLLATE "C",id) AS place FROM visible_services($1) WHERE strpos(lower(name),lower($2))>0 AND ($3='' OR project_id::text=$3)`,
		"SELECT "+serviceItem+serviceTables+"WHERE s.id=batch.id", c.AccountID, strings.TrimSpace(q.Get("q")), q.Get("project"))
}
func service(c *Call) (any, error) {
	var data json.RawMessage
	err := c.Row("SELECT "+serviceItem+serviceTables+"WHERE s.id=$2", c.AccountID, c.ID()).Scan(&data)
	return data, err
}

func (c *Call) Manage() error {
	var allowed bool
	if err := c.Row("SELECT can_manage FROM visible_services($1) WHERE id=$2", c.AccountID, c.ID()).Scan(&allowed); err != nil {
		return err
	}
	if !allowed {
		return Forbidden
	}
	return nil
}
func grants(c *Call) (any, error) {
	if err := c.Manage(); err != nil {
		return nil, err
	}
	return c.Page("SELECT team_id AS id,jsonb_build_object('teamId',team_id) FROM service_grant WHERE service_id=$1", c.ID())
}
func setGrants(c *Call) (any, error) {
	if err := c.Manage(); err != nil {
		return nil, err
	}
	var in struct {
		Version int64
		TeamIDs []int64
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if in.TeamIDs == nil || in.Version <= 0 {
		return nil, Invalid
	}
	var known int
	if err := c.Row("SELECT count(*) FROM (SELECT FROM team WHERE id=ANY($1) AND disabled_at IS NULL ORDER BY id FOR KEY SHARE) t", in.TeamIDs).Scan(&known); err != nil {
		return nil, err
	}
	if known != len(in.TeamIDs) {
		return nil, Invalid
	}
	var owner int64
	err := c.Row("UPDATE service SET version=version+1 WHERE id=$1 AND version=$2 RETURNING owner_id", c.ID(), in.Version).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, Conflict
	}
	if err != nil {
		return nil, err
	}
	if _, err = c.Tx.Exec(c, "DELETE FROM service_grant WHERE service_id=$1", c.ID()); err != nil {
		return nil, err
	}
	for _, team := range in.TeamIDs {
		if team == owner {
			return nil, Invalid
		}
		if _, err = c.Tx.Exec(c, "INSERT INTO service_grant(service_id,team_id) VALUES($1,$2)", c.ID(), team); err != nil {
			return nil, err
		}
	}
	return c.Changed("service.grants", c.ID())
}
