package exposure

import (
	"strconv"

	"pointer/server/internal/identity"
)

// pair reads the two inventories to compare. Both belong to this service. They
// need not follow each other, and either may be the older one.
func pair(c *identity.Call) (from, to int64, err error) {
	if err = visible(c); err != nil {
		return 0, 0, err
	}
	q := c.Req.URL.Query()
	from, err = strconv.ParseInt(q.Get("from"), 10, 64)
	if err == nil {
		to, err = strconv.ParseInt(q.Get("to"), 10, 64)
	}
	if err != nil || from == to {
		return 0, 0, identity.Invalid
	}
	var found int
	err = c.Row("SELECT count(*) FROM sbom_revision r JOIN build b ON b.id=r.build_id WHERE r.id IN ($1,$2) AND b.service_id=$3 AND r.ready_at IS NOT NULL", from, to, c.ID()).Scan(&found)
	if err == nil && found != 2 {
		err = identity.Missing
	}
	return from, to, err
}

// software compares by the identity of the software, so that a new version is
// a change and not a removal. One inventory may hold several versions at once.
const software = `side AS (SELECT software_id AS id,revision_id=$2 AS newer,array_agg(DISTINCT version ORDER BY version) AS versions,min(category) AS category FROM component_occurrence
   WHERE revision_id IN ($1,$2) AND category<>'subject' GROUP BY 1,2),
  difference AS (SELECT id,o.versions AS "from",n.versions AS "to",coalesce(n.category,o.category) AS category,
    CASE WHEN o.versions IS NULL THEN 'added' WHEN n.versions IS NULL THEN 'removed' WHEN o.versions<>n.versions THEN 'changed' ELSE 'unchanged' END AS change
   FROM (SELECT * FROM side WHERE NOT newer) o FULL JOIN (SELECT * FROM side WHERE newer) n USING (id))`

// vulnerable compares by vulnerability. A hit that is gone counts as fixed only
// if the newer inventory was judged and lists that software or its whole class.
// The same holds in the other direction for a hit that is new.
const vulnerable = `sides AS (SELECT r.id,r.id=$2 AS newer,r.matched_at IS NOT NULL AS judged,missing_classes(r.id) AS missing FROM sbom_revision r WHERE r.id IN ($1,$2)),
  hit AS (SELECT a.vulnerability_id AS id,a.revision_id=$2 AS newer,min(a.verdict) AS verdict,max(a.score) AS score,bool_or(a.kev) AS kev,
    array_agg(DISTINCT a.category) AS categories,array_agg(DISTINCT o.software_id) AS software FROM assessment a JOIN component_occurrence o ON o.id=a.component_id
   WHERE a.revision_id IN ($1,$2) AND a.superseded_at IS NULL AND a.verdict IN ('confirmed','suspected') GROUP BY 1,2),
  known AS (SELECT h.id,h.newer,s.judged AND NOT EXISTS(SELECT FROM assessment a WHERE a.revision_id=s.id AND a.vulnerability_id=h.id AND a.superseded_at IS NULL AND a.verdict='undetermined')
    AND (NOT s.missing&&h.categories OR NOT EXISTS(SELECT FROM unnest(h.software) w WHERE NOT EXISTS(SELECT FROM component_occurrence WHERE revision_id=s.id AND software_id=w))) AS sure
   FROM hit h JOIN sides s ON s.newer<>h.newer),
  difference AS (SELECT id,o.verdict AS "from",n.verdict AS "to",greatest(o.score,n.score) AS score,coalesce(o.kev,false) OR coalesce(n.kev,false) AS kev,
    coalesce(o.categories,n.categories) AS categories,coalesce(o.software,n.software) AS software,
    CASE WHEN o.verdict IS NOT NULL AND n.verdict IS NOT NULL THEN 'remaining' WHEN NOT k.sure THEN 'unclear' WHEN n.verdict IS NULL THEN 'fixed' ELSE 'introduced' END AS change
   FROM (SELECT * FROM hit WHERE NOT newer) o FULL JOIN (SELECT * FROM hit WHERE newer) n USING (id) JOIN known k USING (id) WHERE k.newer=(n.verdict IS NOT NULL))`

// comparison sums up both differences and shows production next to them. A
// repaired inventory does not mean that the repaired version runs.
func comparison(c *identity.Call) (any, error) {
	from, to, err := pair(c)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	side := func(id int64) (item map[string]any, err error) {
		return item, c.Row(`SELECT jsonb_build_object('sbomId',r.id,'number',r.number,'createdAt',r.created_at,'effective',b.revision_id=r.id,'components',r.components,
 'judged',CASE WHEN r.matched_at IS NULL THEN 'none' WHEN b.revision_id=r.id THEN 'current' ELSE 'frozen' END,'missing',missing_classes(r.id),
 'build',jsonb_build_object('id',b.id,'name',b.name,'version',b.version),'running',`+running+`) FROM sbom_revision r JOIN build b ON b.id=r.build_id WHERE r.id=$1`, id).Scan(&item)
	}
	if out["from"], err = side(from); err != nil {
		return nil, err
	}
	if out["to"], err = side(to); err != nil {
		return nil, err
	}
	var components, vulnerabilities, production any
	if err = c.Row("WITH "+software+` SELECT jsonb_build_object('added',count(*) FILTER (WHERE change='added'),'removed',count(*) FILTER (WHERE change='removed'),
 'changed',count(*) FILTER (WHERE change='changed'),'unchanged',count(*) FILTER (WHERE change='unchanged')) FROM difference`, from, to).Scan(&components); err != nil {
		return nil, err
	}
	if err = c.Row("WITH "+vulnerable+` SELECT jsonb_build_object('introduced',count(*) FILTER (WHERE change='introduced'),'fixed',count(*) FILTER (WHERE change='fixed'),
 'remaining',count(*) FILTER (WHERE change='remaining'),'unclear',count(*) FILTER (WHERE change='unclear')) FROM difference`, from, to).Scan(&vulnerabilities); err != nil {
		return nil, err
	}
	err = c.Row(`SELECT coalesce(jsonb_agg(jsonb_build_object('id',e.id,'name',e.name,'state',e.state,'completeAt',e.complete_at,
 'versions',(SELECT coalesce(jsonb_agg(jsonb_build_object('build',d.build_name,'version',b.version,'count',d.instances,'status',d.status) ORDER BY d.build_name),'[]')
   FROM deployed_version d LEFT JOIN build b ON b.service_id=e.service_id AND b.name=d.build_name WHERE d.environment_id=e.id)) ORDER BY e.name),'[]')
 FROM environment e WHERE e.service_id=$1 AND e.production`, c.ID()).Scan(&production)
	out["components"], out["vulnerabilities"], out["production"] = components, vulnerabilities, production
	return out, err
}

func comparedComponents(c *identity.Call) (any, error) {
	from, to, err := pair(c)
	if err != nil {
		return nil, err
	}
	return c.Ordered("WITH "+software+` SELECT d.*,row_number() OVER (ORDER BY array_position('{changed,added,removed,unchanged}',d.change),lower(w.name) COLLATE "C",d.id) AS place
 FROM difference d JOIN software w ON w.id=d.id WHERE CASE WHEN $3='' THEN d.change<>'unchanged' ELSE d.change=$3 END`,
		`SELECT jsonb_build_object('id',w.id,'name',w.name,'package',w.identity,'change',batch.change,'category',batch.category,'from',coalesce(batch."from",'{}'),'to',coalesce(batch."to",'{}'))
 FROM software w WHERE w.id=batch.id`, from, to, c.Req.URL.Query().Get("change"))
}

// comparedVulnerabilities also names the production builds that carry each
// vulnerability now, whichever inventories are compared, and those of which
// nobody can tell: without a judgement, or without that class of component.
func comparedVulnerabilities(c *identity.Call) (any, error) {
	from, to, err := pair(c)
	if err != nil {
		return nil, err
	}
	names := func(side string) string {
		return `(SELECT coalesce(jsonb_agg(DISTINCT o.name||coalesce(' '||nullif(o.version,''),'')),'[]') FROM assessment a JOIN component_occurrence o ON o.id=a.component_id
   WHERE a.revision_id=` + side + ` AND a.vulnerability_id=v.id AND a.superseded_at IS NULL AND a.verdict IN ('confirmed','suspected'))`
	}
	return c.Ordered("WITH "+vulnerable+` SELECT *,row_number() OVER (ORDER BY array_position('{introduced,unclear,remaining,fixed}',change),kev DESC,score DESC NULLS LAST,id DESC) AS place
 FROM difference WHERE $3='' OR change=$3`,
		`SELECT jsonb_build_object('key',v.key,'title',v.title,'score',batch.score,'kev',batch.kev,'change',batch.change,
 'from',CASE WHEN batch."from" IS NOT NULL THEN jsonb_build_object('verdict',batch."from",'components',`+names("$1")+`) END,
 'to',CASE WHEN batch."to" IS NOT NULL THEN jsonb_build_object('verdict',batch."to",'components',`+names("$2")+`) END,
 'running',(SELECT coalesce(jsonb_agg(jsonb_build_object('environment',e.name,'build',b.name,'version',b.version,'count',d.instances,'status',d.status) ORDER BY e.name,b.id),'[]')
   FROM environment e JOIN deployed_version d ON d.environment_id=e.id JOIN build b ON b.service_id=e.service_id AND b.name=d.build_name
   WHERE e.service_id=$4 AND e.production AND EXISTS(SELECT FROM assessment WHERE revision_id=b.revision_id AND vulnerability_id=v.id AND superseded_at IS NULL AND verdict IN ('confirmed','suspected'))),
 'unproven',(SELECT coalesce(jsonb_agg(DISTINCT d.build_name),'[]') FROM environment e JOIN deployed_version d ON d.environment_id=e.id LEFT JOIN build b ON b.service_id=e.service_id AND b.name=d.build_name
   LEFT JOIN sbom_revision r ON r.id=b.revision_id WHERE e.service_id=$4 AND e.production AND (r.matched_at IS NULL
    OR NOT EXISTS(SELECT FROM assessment WHERE revision_id=r.id AND vulnerability_id=v.id AND superseded_at IS NULL AND verdict IN ('confirmed','suspected'))
     AND (EXISTS(SELECT FROM assessment WHERE revision_id=r.id AND vulnerability_id=v.id AND superseded_at IS NULL AND verdict='undetermined')
      OR missing_classes(r.id)&&batch.categories AND EXISTS(SELECT FROM unnest(batch.software) w WHERE NOT EXISTS(SELECT FROM component_occurrence WHERE revision_id=r.id AND software_id=w))))),
 'alert',(SELECT jsonb_build_object('id',a.id,'state',a.state) FROM alert a WHERE a.service_id=$4 AND a.vulnerability_id=v.id AND a.environment_id IS NOT NULL ORDER BY a.closed_at IS NOT NULL,a.id DESC LIMIT 1))
 FROM vulnerability v WHERE v.id=batch.id`, from, to, c.Req.URL.Query().Get("change"), c.ID())
}
