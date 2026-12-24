package exposure

import (
	"encoding/json"
	"strings"

	"pointer/server/internal/identity"
)

// held joins the effective inventories of the visible services that list
// software w. Old builds count too, since nobody knows whether they still run.
const held = ` FROM component_occurrence o JOIN build b ON b.revision_id=o.revision_id WHERE o.software_id=w.id AND o.category<>'subject' AND b.service_id IN (SELECT id FROM visible_services($1))`

const hits = ` JOIN assessment a ON a.component_id=o.id AND a.superseded_at IS NULL AND a.verdict IN ('confirmed','suspected')`

const softwareItem = `jsonb_build_object('id',w.id,'name',w.name,'package',CASE WHEN w.identity NOT LIKE 'name/%' THEN w.identity END)||
 (SELECT jsonb_build_object('services',count(DISTINCT b.service_id),'versions',count(DISTINCT o.version),'sample',(array_agg(DISTINCT o.version))[:5])` + held + `)||
 (SELECT jsonb_build_object('confirmed',count(DISTINCT a.vulnerability_id) FILTER (WHERE a.verdict='confirmed'),'suspected',count(DISTINCT a.vulnerability_id) FILTER (WHERE a.verdict='suspected'),
   'score',max(a.score),'kev',coalesce(bool_or(a.kev),false)) FROM component_occurrence o JOIN build b ON b.revision_id=o.revision_id` + hits + `
   WHERE o.software_id=w.id AND o.category<>'subject' AND b.service_id IN (SELECT id FROM visible_services($1)))`

// components finds software in the visible services. The security team sees
// every service, so its search starts from the catalog and stays quick.
func components(c *identity.Call) (any, error) {
	q := c.Req.URL.Query()
	ids := "SELECT o.software_id" + ` FROM build b JOIN component_occurrence o ON o.revision_id=b.revision_id WHERE o.category<>'subject' AND b.service_id IN (SELECT id FROM visible_services($1))`
	where := "w.id IN (" + ids + ")"
	switch {
	case q.Get("risk") != "":
		where = `w.id IN (SELECT o.software_id FROM build b JOIN assessment a ON a.revision_id=b.revision_id AND a.superseded_at IS NULL AND a.verdict IN ('confirmed','suspected')
  JOIN component_occurrence o ON o.id=a.component_id WHERE o.category<>'subject' AND b.service_id IN (SELECT id FROM visible_services($1)))`
	case c.Has("security_admin"):
		// OFFSET keeps one short lookup per name instead of a read of all inventories.
		where = "$1::bigint IS NOT NULL AND EXISTS(SELECT FROM component_occurrence o JOIN build b ON b.revision_id=o.revision_id WHERE o.software_id=w.id AND o.category<>'subject' OFFSET 0)"
	}
	return c.Ordered(`SELECT w.id,row_number() OVER (ORDER BY lower(w.name) COLLATE "C",w.id) AS place FROM software w WHERE ($2='' OR strpos(lower(w.name||' '||w.identity),lower($2))>0) AND `+where,
		"SELECT "+softwareItem+" FROM software w WHERE w.id=batch.id", c.AccountID, strings.TrimSpace(q.Get("q")))
}

func component(c *identity.Call) (any, error) {
	var data json.RawMessage
	err := c.Row("SELECT "+softwareItem+`||jsonb_build_object(
 'releases',(SELECT coalesce(jsonb_agg(item ORDER BY place),'[]') FROM (SELECT row_number() OVER (ORDER BY production DESC,builds DESC,version) AS place,
   jsonb_build_object('version',version,'services',services,'builds',builds,'production',production,'confirmed',confirmed,'suspected',suspected) AS item
   FROM (SELECT o.version,count(DISTINCT b.service_id) AS services,count(DISTINCT b.id) AS builds,count(DISTINCT b.service_id) FILTER (WHERE `+inProduction+`) AS production,
     count(DISTINCT a.vulnerability_id) FILTER (WHERE a.verdict='confirmed') AS confirmed,count(DISTINCT a.vulnerability_id) FILTER (WHERE a.verdict='suspected') AS suspected
    FROM component_occurrence o JOIN build b ON b.revision_id=o.revision_id LEFT`+hits+` WHERE o.software_id=w.id AND o.category<>'subject' AND b.service_id IN (SELECT id FROM visible_services($1)) GROUP BY o.version) g ORDER BY place LIMIT 50) x),
 'vulnerabilities',(SELECT coalesce(jsonb_agg(item ORDER BY place),'[]') FROM (SELECT row_number() OVER (ORDER BY g.kev DESC,g.score DESC NULLS LAST,v.id DESC) AS place,
   jsonb_build_object('key',v.key,'title',v.title,'verdict',g.verdict,'score',g.score,'kev',g.kev,'versions',g.versions,'services',g.services) AS item
   FROM (SELECT a.vulnerability_id,min(a.verdict) AS verdict,max(a.score) AS score,bool_or(a.kev) AS kev,array_agg(DISTINCT o.version) AS versions,count(DISTINCT b.service_id) AS services
    FROM component_occurrence o JOIN build b ON b.revision_id=o.revision_id`+hits+` WHERE o.software_id=w.id AND o.category<>'subject' AND b.service_id IN (SELECT id FROM visible_services($1)) GROUP BY 1) g
   JOIN vulnerability v ON v.id=g.vulnerability_id ORDER BY place LIMIT 100) x)) FROM software w WHERE w.id=$2 AND EXISTS(SELECT`+held+`)`, c.AccountID, c.ID()).Scan(&data)
	return data, err
}

// occurrences lists where the software is, with the way it gets in.
func occurrences(c *identity.Call) (any, error) {
	return c.Ordered(`SELECT o.id,row_number() OVER (ORDER BY `+inProduction+` DESC,lower(s.name) COLLATE "C",b.id DESC,o.id) AS place
 FROM component_occurrence o JOIN build b ON b.revision_id=o.revision_id JOIN visible_services($1) s ON s.id=b.service_id WHERE o.software_id=$2 AND o.category<>'subject' AND ($3 OR o.version=$4)`,
		`SELECT jsonb_build_object('id',o.id,'version',o.version,'category',o.category,'service',jsonb_build_object('id',s.id,'name',s.name),'build',jsonb_build_object('id',b.id,'name',b.name,'version',b.version),
 'sbomId',o.revision_id,'historical',b.historical,'running',`+running+`,'path',dependency_path(o.id),'parents',(SELECT count(*) FROM dependency_edge WHERE child_id=o.id),'risk',component_risk(o.id))
 FROM component_occurrence o JOIN build b ON b.revision_id=o.revision_id JOIN service s ON s.id=b.service_id WHERE o.id=batch.id`,
		c.AccountID, c.ID(), !c.Req.URL.Query().Has("version"), c.Req.URL.Query().Get("version"))
}
