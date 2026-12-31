package deployment

import (
	"encoding/json"
	"errors"
	"strconv"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/alerts"
	"pointer/server/internal/identity"
	"pointer/server/internal/reachability"
)

const classification = `jsonb_build_object('id',id,'name',name,'production',production,
 'source',CASE WHEN production_override IS NULL THEN 'inherited' ELSE 'explicit' END,'version',classification_version)`

func classifications(c *identity.Call) (any, error) {
	if err := visible(c); err != nil {
		return nil, err
	}
	return c.Page("SELECT id,"+classification+" FROM environment WHERE service_id=$1", c.ID())
}

func classify(c *identity.Call) (any, error) {
	var allowed bool
	if err := c.Row("SELECT can_manage FROM visible_services($1) WHERE id=$2", c.AccountID, c.ID()).Scan(&allowed); err != nil {
		return nil, err
	}
	if !allowed {
		return nil, identity.Forbidden
	}
	var in struct {
		Name       string
		Production *bool
		Version    *int64
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if !identity.ValidName(in.Name) || in.Production == nil || in.Version == nil || *in.Version < 0 {
		return nil, identity.Invalid
	}
	if err := c.ActiveService(c.ID()); err != nil {
		return nil, err
	}

	var id int64
	var before *bool
	var data json.RawMessage
	var err error
	if *in.Version == 0 {
		err = c.Row(`INSERT INTO environment(service_id,name,production,production_override)
 VALUES($1,$2,$3,$3) ON CONFLICT (service_id,lower(name)) DO NOTHING RETURNING id,`+classification, c.ID(), in.Name, *in.Production).Scan(&id, &data)
	} else {
		err = c.Row(`SELECT id,production FROM environment WHERE service_id=$1 AND lower(name)=lower($2)
 AND classification_version=$3 FOR NO KEY UPDATE`, c.ID(), in.Name, *in.Version).Scan(&id, &before)
		if err == nil {
			err = c.Row(`UPDATE environment SET production=$2,production_override=$2,classification_version=classification_version+1
 WHERE id=$1 RETURNING `+classification, id, *in.Production).Scan(&data)
		}
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, identity.Conflict
	}
	if err != nil {
		return nil, err
	}
	result, _ := json.Marshal(map[string]any{"before": before, "after": *in.Production, "previousVersion": *in.Version, "serviceId": c.ID()})
	if err = c.Audit("environment.classify", strconv.FormatInt(id, 10), string(result)); err != nil {
		return nil, err
	}
	if before != nil && *before != *in.Production {
		err = reassess(c, id, *before, *in.Production, nil)
	}
	return data, err
}

func reassess(c *identity.Call, environment int64, before, production bool, reopened []int64) error {
	change := alerts.Change{Services: []int64{c.ID()}, Builds: reopened}
	if before && !production {
		change.DemotedEnvironment = environment
	}
	if err := alerts.Reconcile(c, c.Tx, change); err != nil {
		return err
	}
	if production {
		return reachability.PlanForChange(c, c.Tx, reachability.Change{Services: change.Services})
	}
	return nil
}
