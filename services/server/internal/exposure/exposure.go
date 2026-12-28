// Package exposure answers where the company meets a vulnerability: the
// services, the ways a component gets into them, what still runs, and how one
// inventory differs from another. Every answer starts from the services that
// the reader may see.
package exposure

import (
	"net/http"

	"pointer/server/internal/alerts"
	"pointer/server/internal/identity"
	"pointer/server/internal/intelligence"
)

func Register(m *http.ServeMux, auth *identity.Server) {
	route := func(path string, fn identity.Action) { auth.Route(m, "GET", path, "member", 0, fn) }
	route("vulnerabilities/{key}/impact", impact)
	route("services/{id}/trend", trend)
	route("services/{id}/comparison", comparison)
	route("services/{id}/comparison/components", comparedComponents)
	route("services/{id}/comparison/vulnerabilities", comparedVulnerabilities)
	route("components", components)
	route("components/{id}", component)
	route("components/{id}/occurrences", occurrences)
}

// running tells where a build b still runs, production first.
const running = `(SELECT coalesce(jsonb_agg(jsonb_build_object('environment',e.name,'production',e.production,'count',d.instances,'status',d.status) ORDER BY e.production DESC,e.name),'[]')
  FROM environment e JOIN deployed_version d ON d.environment_id=e.id WHERE e.service_id=b.service_id AND d.build_name=b.name)`

const inProduction = `EXISTS(SELECT FROM environment e JOIN deployed_version d ON d.environment_id=e.id WHERE e.service_id=b.service_id AND e.production AND d.build_name=b.name)`

// impact lists the services that one vulnerability concerns, those with an
// unfinished case in production first. Closed cases stay, as proof of the fix.
func impact(c *identity.Call) (any, error) {
	id, err := intelligence.Find(c, c.Req.PathValue("key"))
	if err != nil {
		return nil, err
	}
	return c.Ordered(`WITH hit AS (SELECT b.service_id,bool_or(a.verdict='confirmed') AS confirmed,bool_or(a.verdict IN ('confirmed','suspected')) AS likely
   FROM assessment a JOIN build b ON b.revision_id=a.revision_id
   WHERE a.vulnerability_id=$2 AND a.superseded_at IS NULL AND a.verdict IN ('confirmed','suspected','undetermined') GROUP BY b.service_id),
  matter AS (SELECT service_id,bool_or(closed_at IS NULL) AS open,bool_or(closed_at IS NULL AND environment_id IS NOT NULL) AS production FROM alert WHERE vulnerability_id=$2 GROUP BY service_id)
 SELECT s.id,s.can_work,row_number() OVER (ORDER BY coalesce(m.production,false) DESC,coalesce(m.open,false) DESC,coalesce(h.confirmed,false) DESC,coalesce(h.likely,false) DESC,lower(s.name) COLLATE "C",s.id) AS place
 FROM visible_services($1) s LEFT JOIN hit h ON h.service_id=s.id LEFT JOIN matter m ON m.service_id=s.id WHERE h.service_id IS NOT NULL OR m.service_id IS NOT NULL`,
		`SELECT jsonb_build_object('service',jsonb_build_object('id',s.id,'name',s.name),'project',jsonb_build_object('id',p.id,'name',p.name),
 'team',CASE WHEN t.id IS NOT NULL THEN jsonb_build_object('id',t.id,'name',t.name) END,
 'canWork',batch.can_work,
 'alerts',(SELECT coalesce(jsonb_agg(item ORDER BY closed,id DESC),'[]') FROM (SELECT a.id,a.closed_at IS NOT NULL AS closed,`+alerts.Line+` AS item FROM alert a`+alerts.LineTables+`
   WHERE a.service_id=batch.id AND a.vulnerability_id=$2 AND a.state<>'promoted' ORDER BY a.closed_at IS NOT NULL,a.id DESC LIMIT 10) x),
 'environments',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',e.id,'name',e.name,'production',e.production,'state',e.state,'completeAt',e.complete_at,'versions',`+versions+`) ORDER BY e.production DESC,e.name),'[]')
   FROM environment e WHERE e.service_id=s.id),
 'hits',(SELECT coalesce(jsonb_agg(item ORDER BY place),'[]') FROM (SELECT row_number() OVER (ORDER BY `+inProduction+` DESC,CASE WHEN a.verdict='confirmed' AND cu.verdict='used' THEN 0 ELSE 1 END,CASE a.verdict WHEN 'confirmed' THEN 1 WHEN 'suspected' THEN 2 ELSE 3 END,b.id DESC,a.id) AS place,jsonb_build_object('assessmentId',a.id,'verdict',a.verdict,
    'reason',a.reason,'urgency',a.urgency,'exempt',b.historical AND b.retired_at IS NOT NULL,'build',jsonb_build_object('id',b.id,'name',b.name,'version',b.version),'sbomId',a.revision_id,'running',`+running+`,
    'source',`+alerts.SourceCoordinatesSQL("b")+`,'codeUsage',`+alerts.CodeUsageSelectSQL("cu", "b")+`,
    'component',jsonb_build_object('id',o.id,'softwareId',o.software_id,'name',o.name,'version',o.version,'category',o.category),'path',dependency_path(o.id),
    'parents',(SELECT count(*) FROM dependency_edge WHERE child_id=o.id)) AS item
   FROM build b JOIN assessment a ON a.revision_id=b.revision_id AND a.superseded_at IS NULL AND a.vulnerability_id=$2 AND a.verdict IN ('confirmed','suspected','undetermined')
   JOIN component_occurrence o ON o.id=a.component_id LEFT JOIN code_usage_assessment cu ON cu.assessment_id=a.id AND cu.superseded_at IS NULL WHERE b.service_id=s.id ORDER BY place LIMIT 20) x),
 'total',(SELECT count(*) FROM build b JOIN assessment a ON a.revision_id=b.revision_id AND a.superseded_at IS NULL AND a.vulnerability_id=$2 AND a.verdict IN ('confirmed','suspected','undetermined') WHERE b.service_id=s.id))
 FROM service s JOIN project p ON p.id=s.project_id LEFT JOIN team t ON t.id=s.owner_id WHERE s.id=batch.id`, c.AccountID, id)
}

// versions says for each version in environment e whether vulnerability $2
// applies. Unknown means that nothing was compared or the version was outside
// listed advisory spans (not that it is safe).
const versions = `(SELECT coalesce(jsonb_agg(jsonb_build_object('build',d.build_name,'version',b.version,'count',d.instances,'status',d.status,
   'verdict',CASE WHEN r.matched_at IS NULL THEN 'unknown' WHEN v.rank=1 THEN 'confirmed' WHEN v.rank=2 THEN 'suspected' WHEN v.rank=3 THEN 'unknown' ELSE 'none' END,
   'reason',CASE WHEN r.matched_at IS NULL THEN 'not_compared' WHEN v.rank=3 THEN 'unlisted_version' END) ORDER BY d.build_name),'[]')
  FROM deployed_version d LEFT JOIN build b ON b.service_id=e.service_id AND b.name=d.build_name LEFT JOIN sbom_revision r ON r.id=b.revision_id
  LEFT JOIN LATERAL (SELECT min(CASE verdict WHEN 'confirmed' THEN 1 WHEN 'suspected' THEN 2 WHEN 'undetermined' THEN 3 END) AS rank
    FROM assessment WHERE revision_id=r.id AND superseded_at IS NULL AND vulnerability_id=$2 AND verdict IN ('confirmed','suspected','undetermined')) v ON r.matched_at IS NOT NULL
  WHERE d.environment_id=e.id)`

func visible(c *identity.Call) error {
	return c.Row("SELECT id FROM visible_services($1) WHERE id=$2", c.AccountID, c.ID()).Scan(new(int64))
}

// trend shows what the newest builds carry by the intelligence of today, and
// how the alerts of the service moved during the last eight weeks.
func trend(c *identity.Call) (any, error) {
	if err := visible(c); err != nil {
		return nil, err
	}
	var data map[string]any
	return data, c.Row(`WITH worst AS (SELECT b.id,a.vulnerability_id,bool_or(a.verdict='confirmed') AS confirmed,max(a.score) FILTER (WHERE a.verdict='confirmed') AS score,coalesce(bool_or(a.kev) FILTER (WHERE a.verdict='confirmed'),false) AS kev
   FROM (SELECT b.id,b.revision_id FROM build b JOIN sbom_revision r ON r.id=b.revision_id AND r.matched_at IS NOT NULL WHERE b.service_id=$1 ORDER BY b.id DESC LIMIT 12) b
   JOIN assessment a ON a.revision_id=b.revision_id AND a.superseded_at IS NULL AND a.verdict IN ('confirmed','suspected') GROUP BY b.id,a.vulnerability_id),
  shown AS (SELECT b.*,r.created_at AS imported FROM build b JOIN sbom_revision r ON r.id=b.revision_id AND r.matched_at IS NOT NULL WHERE b.service_id=$1 ORDER BY b.id DESC LIMIT 12),
  weeks AS (SELECT now()-(g+1)*interval '7 days' AS "from",now()-g*interval '7 days' AS "to" FROM generate_series(0,7) g),
  mine AS (SELECT * FROM alert WHERE service_id=$1 AND state<>'promoted')
 SELECT jsonb_build_object('builds',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',b.id,'name',b.name,'version',b.version,'sbomId',b.revision_id,'importedAt',b.imported,'historical',b.historical,'running',`+running+`,
   'critical',(SELECT count(*) FROM worst w WHERE w.id=b.id AND w.score>=9),'high',(SELECT count(*) FROM worst w WHERE w.id=b.id AND w.score>=7 AND w.score<9),
   'medium',(SELECT count(*) FROM worst w WHERE w.id=b.id AND w.score>=4 AND w.score<7),'low',(SELECT count(*) FROM worst w WHERE w.id=b.id AND w.score<4),
   'unscored',(SELECT count(*) FROM worst w WHERE w.id=b.id AND w.confirmed AND w.score IS NULL),'suspected',(SELECT count(*) FROM worst w WHERE w.id=b.id AND NOT w.confirmed),
   'kev',(SELECT count(*) FROM worst w WHERE w.id=b.id AND w.kev)) ORDER BY b.id),'[]') FROM shown b),
  'weeks',(SELECT jsonb_agg(jsonb_build_object('from',w."from",'to',w."to",'opened',(SELECT count(*) FROM mine WHERE opened_at>=w."from" AND opened_at<w."to"),
   'closed',(SELECT count(*) FROM mine WHERE closed_at>=w."from" AND closed_at<w."to"),
   'unfinished',(SELECT count(*) FROM mine WHERE opened_at<w."to" AND (closed_at IS NULL OR closed_at>=w."to"))) ORDER BY w."from") FROM weeks w))`, c.ID()).Scan(&data)
}
