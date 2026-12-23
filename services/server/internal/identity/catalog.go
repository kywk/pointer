package identity

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

// These are links to public datasets, not local ingestion or freshness claims.
func references(c *call) (any, error) {
	return c.page(`SELECT id,jsonb_build_object('id',id,'name',name,'url',url) FROM (VALUES
 (1,'CVE','https://www.cve.org/'),(2,'CISA KEV','https://www.cisa.gov/known-exploited-vulnerabilities-catalog')
 ) AS refs(id,name,url)`)
}

func teams(c *call) (any, error) {
	return c.page(`SELECT id,jsonb_build_object('id',id,'name',name) FROM team t
 WHERE $2 OR EXISTS(SELECT FROM membership WHERE account_id=$1 AND team_id=t.id)`, c.accountID, c.has("system_admin") || c.has("security_admin"))
}
func createTeam(c *call) (any, error) {
	var in struct{ Name string }
	if err := c.read(&in); err != nil {
		return nil, err
	}
	if !validName(in.Name) {
		return nil, invalid
	}
	var id int64
	if err := c.row("INSERT INTO team(name) VALUES($1) RETURNING id", in.Name).Scan(&id); err != nil {
		return nil, err
	}
	return c.changed("team.create", id)
}
func projects(c *call) (any, error) {
	return c.page(`SELECT id,jsonb_build_object('id',id,'name',name,'teamId',team_id)
 FROM project p WHERE $2 OR EXISTS(SELECT FROM membership WHERE account_id=$1 AND team_id=p.team_id)`, c.accountID, c.has("security_admin"))
}
func (c *call) owner(team int64) error {
	var role string
	err := c.row("SELECT role FROM membership WHERE account_id=$1 AND team_id=$2", c.accountID, team).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return missing
	}
	if err != nil {
		return err
	}
	if role != "team_owner" {
		return forbidden
	}
	return nil
}
func createProject(c *call) (any, error) {
	var in struct {
		Name   string
		TeamID int64
	}
	if err := c.read(&in); err != nil {
		return nil, err
	}
	if !validName(in.Name) || in.TeamID <= 0 {
		return nil, invalid
	}
	if err := c.owner(in.TeamID); err != nil {
		return nil, err
	}
	var id int64
	if err := c.row("INSERT INTO project(name,team_id) VALUES($1,$2) RETURNING id", in.Name, in.TeamID).Scan(&id); err != nil {
		return nil, err
	}
	return c.changed("project.create", id)
}
func createService(c *call) (any, error) {
	var in struct {
		Name      string
		ProjectID int64
	}
	if err := c.read(&in); err != nil {
		return nil, err
	}
	if !validName(in.Name) || in.ProjectID <= 0 {
		return nil, invalid
	}
	var id, teamID int64
	if err := c.row("SELECT team_id FROM project WHERE id=$1", in.ProjectID).Scan(&teamID); err != nil {
		return nil, err
	}
	if err := c.owner(teamID); err != nil {
		return nil, err
	}
	if err := c.row("INSERT INTO service(name,project_id,owner_id) VALUES($1,$2,$3) RETURNING id", in.Name, in.ProjectID, teamID).Scan(&id); err != nil {
		return nil, err
	}
	return c.changed("service.create", id)
}

const serviceSelect = `SELECT id,jsonb_build_object('id',id,'name',name,'projectId',project_id,
 'ownerId',owner_id,'version',version,'canManage',can_manage,'canDeploy',can_deploy,'canWork',can_work)
 FROM visible_services($1)`

func services(c *call) (any, error) {
	search := strings.TrimSpace(c.req.URL.Query().Get("q"))
	return c.page(serviceSelect+" WHERE strpos(lower(name),lower($2))>0", c.accountID, search)
}
func service(c *call) (any, error) {
	var id int64
	var data json.RawMessage
	err := c.row(serviceSelect+" WHERE id=$2", c.accountID, c.id()).Scan(&id, &data)
	return data, err
}

func (c *call) manage() error {
	var allowed bool
	if err := c.row("SELECT can_manage FROM visible_services($1) WHERE id=$2", c.accountID, c.id()).Scan(&allowed); err != nil {
		return err
	}
	if !allowed {
		return forbidden
	}
	return nil
}
func grants(c *call) (any, error) {
	if err := c.manage(); err != nil {
		return nil, err
	}
	return c.page("SELECT team_id AS id,jsonb_build_object('teamId',team_id) FROM service_grant WHERE service_id=$1", c.id())
}
func setGrants(c *call) (any, error) {
	if err := c.manage(); err != nil {
		return nil, err
	}
	var in struct {
		Version int64
		TeamIDs []int64
	}
	if err := c.read(&in); err != nil {
		return nil, err
	}
	if in.TeamIDs == nil || in.Version <= 0 {
		return nil, invalid
	}
	var owner int64
	err := c.row("UPDATE service SET version=version+1 WHERE id=$1 AND version=$2 RETURNING owner_id", c.id(), in.Version).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, conflict
	}
	if err != nil {
		return nil, err
	}
	if _, err = c.tx.Exec(c, "DELETE FROM service_grant WHERE service_id=$1", c.id()); err != nil {
		return nil, err
	}
	for _, team := range in.TeamIDs {
		if team == owner {
			return nil, invalid
		}
		if _, err = c.tx.Exec(c, "INSERT INTO service_grant(service_id,team_id) VALUES($1,$2)", c.id(), team); err != nil {
			return nil, err
		}
	}
	return c.changed("service.grants", c.id())
}
