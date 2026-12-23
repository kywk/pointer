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
	return c.Page(`SELECT id,jsonb_build_object('id',id,'name',name) FROM team t
 WHERE $2 OR EXISTS(SELECT FROM membership WHERE account_id=$1 AND team_id=t.id)`, c.AccountID, c.Has("system_admin") || c.Has("security_admin"))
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
	return c.Page(`SELECT id,jsonb_build_object('id',id,'name',name,'teamId',team_id)
 FROM project p WHERE $2 OR EXISTS(SELECT FROM membership WHERE account_id=$1 AND team_id=p.team_id)`, c.AccountID, c.Has("security_admin"))
}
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
	return nil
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
	if err := c.Row("INSERT INTO service(name,project_id,owner_id) VALUES($1,$2,$3) RETURNING id", in.Name, in.ProjectID, teamID).Scan(&id); err != nil {
		return nil, err
	}
	return c.Changed("service.create", id)
}

const serviceSelect = `SELECT id,jsonb_build_object('id',id,'name',name,'projectId',project_id,
 'ownerId',owner_id,'version',version,'canManage',can_manage,'canDeploy',can_deploy,'canWork',can_work)
 FROM visible_services($1)`

func services(c *Call) (any, error) {
	search := strings.TrimSpace(c.Req.URL.Query().Get("q"))
	return c.Page(serviceSelect+" WHERE strpos(lower(name),lower($2))>0", c.AccountID, search)
}
func service(c *Call) (any, error) {
	var id int64
	var data json.RawMessage
	err := c.Row(serviceSelect+" WHERE id=$2", c.AccountID, c.ID()).Scan(&id, &data)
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
