package surface

import (
	"encoding/json"
	"net/http"

	"pointer/server/internal/identity"
	"pointer/server/internal/intelligence"
)

// Register exposes read-only endpoints for extracted vulnerable functional surfaces.
func Register(m *http.ServeMux, auth *identity.Server) {
	auth.Route(m, "GET", "vulnerabilities/{key}/surfaces", "member", 0, surfaces)
}

func surfaces(c *identity.Call) (any, error) {
	id, err := intelligence.Find(c, c.Req.PathValue("key"))
	if err != nil {
		return nil, err
	}
	var data json.RawMessage
	err = c.Row(`WITH own AS (
  SELECT e.id,e.seen,e.finished_at,j.state AS job_state
  FROM surface_extraction e JOIN job j ON j.id=e.job_id
  WHERE e.vulnerability_id=$1
),
newest AS (
  SELECT max(d.revision_id) AS id
  FROM document_vulnerability l JOIN document d ON d.id=l.document_id JOIN document_revision r ON r.id=d.revision_id
  WHERE l.vulnerability_id=$1 AND NOT r.withdrawn
),
latest_surfaces AS (
  SELECT DISTINCT ON (package_key)
    id,package_key,revision,status,summary,affected_modules,affected_symbols,required_conditions,citations,provider,generator,confidence,generated_at
  FROM vulnerable_surface
  WHERE vulnerability_id=$1
  ORDER BY package_key,revision DESC
)
SELECT jsonb_build_object(
  'state',coalesce(
    (SELECT CASE WHEN finished_at IS NOT NULL THEN 'done' WHEN job_state IN ('queued','running') THEN 'waiting' ELSE 'failed' END FROM own ORDER BY id DESC LIMIT 1),
    (SELECT CASE WHEN mode='off' THEN 'off' ELSE 'none' END FROM ai_setting)
  ),
  'outdated',coalesce((SELECT seen<(SELECT id FROM newest) FROM own WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 1),false),
  'items',coalesce((SELECT jsonb_agg(jsonb_build_object(
    'id',id,
    'packageKey',package_key,
    'revision',revision,
    'status',status,
    'summary',summary,
    'affectedModules',affected_modules,
    'affectedSymbols',affected_symbols,
    'requiredConditions',required_conditions,
    'citations',citations,
    'provider',provider,
    'generator',generator,
    'confidence',confidence,
    'generatedAt',generated_at
  ) ORDER BY package_key) FROM latest_surfaces),'[]')
)`, id).Scan(&data)
	return data, err
}
