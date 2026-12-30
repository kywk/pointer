// Package report produces structured two-stage impact assessment reports in
// JSON, Markdown, and PDF formats for single vulnerabilities and single alerts.
package report

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"time"

	"pointer/server/internal/alerts"
	"pointer/server/internal/identity"
	"pointer/server/internal/intelligence"
)

const (
	maxAffectedPackages      = 100
	maxReportServices        = 50
	maxHitsPerService        = 20
	maxUnlistedUnknownBuilds = 20
	maxCodeUsageEntries      = 100
	maxAlertActivities       = 50
)

// Register attaches the two-stage report export endpoints.
func Register(m *http.ServeMux, auth *identity.Server) {
	auth.Route(m, "GET", "vulnerabilities/{key}/report", "member", 0, vulnerabilityReport)
	auth.Route(m, "GET", "alerts/{id}/report", "member", 0, alertReport)
}

func parseFormat(c *identity.Call) (string, error) {
	q := c.Req.URL.Query()
	if !q.Has("format") {
		return "json", nil
	}
	f := q.Get("format")
	if !slices.Contains([]string{"json", "markdown", "pdf"}, f) {
		return "", identity.Invalid
	}
	return f, nil
}

func severityFromScore(score *float64) string {
	if score == nil || *score <= 0 {
		return "unscored"
	}
	switch {
	case *score >= 9.0:
		return "critical"
	case *score >= 7.0:
		return "high"
	case *score >= 4.0:
		return "medium"
	default:
		return "low"
	}
}

func loadVulnerability(c *identity.Call, vulnID int64) (ReportVulnerability, bool, error) {
	var raw json.RawMessage
	err := c.Row(`WITH v AS (SELECT * FROM vulnerability WHERE id=$1),
 part AS (SELECT d.id,d.kind,d.external_id,r.id AS revision,r.title,r.body,r.url,r.published_at,r.modified_at,r.withdrawn,r.origins,r.raw,s.name AS source,s.trust
  FROM v JOIN document_vulnerability l ON l.vulnerability_id=v.id JOIN document d ON d.id=l.document_id JOIN document_revision r ON r.id=d.revision_id JOIN source s ON s.id=d.source_id
  WHERE d.kind<>'article' ORDER BY s.trust,d.id LIMIT 100),
 lead AS (SELECT * FROM part WHERE body<>'' AND kind='vulnerability' ORDER BY withdrawn,trust='C',external_id<>(SELECT key FROM v),id LIMIT 1)
 SELECT jsonb_build_object(
  'id',v.id,'key',v.key,'title',v.title,'score',v.score::float8,
  'severity',CASE WHEN v.score IS NULL OR v.score<=0 THEN 'unscored' WHEN v.score>=9.0 THEN 'critical' WHEN v.score>=7.0 THEN 'high' WHEN v.score>=4.0 THEN 'medium' ELSE 'low' END,
  'immediate',v.kev OR coalesce(v.score>=9.0,false),
  'kev',v.kev,'confirmed',v.confirmed,'withdrawn',v.withdrawn,'publishedAt',v.published_at,'updatedAt',coalesce(v.updated_at,now()),
  'aliases',(SELECT coalesce(jsonb_agg(alias ORDER BY alias),'[]') FROM vulnerability_alias WHERE vulnerability_id=v.id),
  'description',(SELECT jsonb_build_object('text',body,'documentId',id,'source',source) FROM lead),
  'exploitation',(SELECT jsonb_build_object('documentId',id,'listedAt',published_at,'action',nullif(convert_from(raw,'UTF8')::jsonb->>'requiredAction',''),'dueDate',nullif(convert_from(raw,'UTF8')::jsonb->>'dueDate',''))
    FROM part WHERE kind='kev' AND NOT withdrawn AND trust<>'C' LIMIT 1),
  'affectedPackages',(SELECT coalesce(jsonb_agg(item ORDER BY place),'[]') FROM (SELECT a.package_key||' '||a.release||' '||p.trust||' '||lpad(a.id::text,20,'0') AS place,
    jsonb_build_object('package',a.package_key,'release',a.release,'otherwise',a.otherwise,'conditional',a.conditional,'spans',a.spans,'documentId',p.id,'source',p.source,'trust',p.trust,
     'fixed',to_jsonb(fixed_versions(a.otherwise,a.spans))) AS item
    FROM part p JOIN affected_package a ON a.revision_id=p.revision WHERE NOT p.withdrawn ORDER BY 1 LIMIT $2) x)
 ) FROM v`, vulnID, maxAffectedPackages+1).Scan(&raw)
	if err != nil {
		return ReportVulnerability{}, false, err
	}
	var out ReportVulnerability
	if err := json.Unmarshal(raw, &out); err != nil {
		return ReportVulnerability{}, false, err
	}
	if out.Aliases == nil {
		out.Aliases = []string{}
	}
	truncated := false
	if len(out.AffectedPackages) > maxAffectedPackages {
		out.AffectedPackages = out.AffectedPackages[:maxAffectedPackages]
		truncated = true
	}
	if out.AffectedPackages == nil {
		out.AffectedPackages = []AffectedPackage{}
	}
	return out, truncated, nil
}

func loadSurfaces(c *identity.Call, vulnID int64) (SurfaceStatus, error) {
	var raw json.RawMessage
	err := c.Row(`WITH own AS (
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
    'id',id,'packageKey',package_key,'revision',revision,'status',status,'summary',summary,
    'affectedModules',affected_modules,'affectedSymbols',affected_symbols,'requiredConditions',required_conditions,
    'citations',citations,'provider',provider,'generator',generator,'confidence',confidence::float8,'generatedAt',generated_at
  ) ORDER BY package_key) FROM latest_surfaces),'[]')
)`, vulnID).Scan(&raw)
	if err != nil {
		return SurfaceStatus{}, err
	}
	var out SurfaceStatus
	if err := json.Unmarshal(raw, &out); err != nil {
		return SurfaceStatus{}, err
	}
	if out.Items == nil {
		out.Items = []VulnerableSurface{}
	}
	return out, nil
}

const runningSQL = `(SELECT coalesce(jsonb_agg(jsonb_build_object('environment',e.name,'production',e.production,'count',d.instances,'status',d.status) ORDER BY e.production DESC,e.name),'[]')
  FROM environment e JOIN deployed_version d ON d.environment_id=e.id WHERE e.service_id=b.service_id AND d.build_name=b.name)`

const envVersionsSQL = `(SELECT coalesce(jsonb_agg(jsonb_build_object('build',d.build_name,'version',b.version,'count',d.instances,'status',d.status,
   'verdict',CASE WHEN r.matched_at IS NULL THEN 'unknown' WHEN v.rank=1 THEN 'confirmed' WHEN v.rank=2 THEN 'suspected' WHEN v.rank=3 THEN 'unknown' ELSE 'none' END,
   'reason',CASE WHEN r.matched_at IS NULL THEN 'not_compared' WHEN v.rank=3 THEN 'unlisted_version' END) ORDER BY d.build_name),'[]')
  FROM deployed_version d LEFT JOIN build b ON b.service_id=e.service_id AND b.name=d.build_name LEFT JOIN sbom_revision r ON r.id=b.revision_id
  LEFT JOIN LATERAL (SELECT min(CASE verdict WHEN 'confirmed' THEN 1 WHEN 'suspected' THEN 2 WHEN 'undetermined' THEN 3 END) AS rank
    FROM assessment WHERE revision_id=r.id AND superseded_at IS NULL AND vulnerability_id=$2 AND verdict IN ('confirmed','suspected','undetermined')) v ON r.matched_at IS NOT NULL
  WHERE d.environment_id=e.id)`

const inProductionSQL = `EXISTS(SELECT FROM environment e JOIN deployed_version d ON d.environment_id=e.id WHERE e.service_id=b.service_id AND e.production AND d.build_name=b.name)`

func vulnerabilityReport(c *identity.Call) (any, error) {
	format, err := parseFormat(c)
	if err != nil {
		return nil, err
	}
	vulnID, err := intelligence.Find(c, c.Req.PathValue("key"))
	if err != nil {
		return nil, err
	}
	vuln, vulnTruncated, err := loadVulnerability(c, vulnID)
	if err != nil {
		return nil, err
	}
	surfaces, err := loadSurfaces(c, vulnID)
	if err != nil {
		return nil, err
	}

	var totalServices int
	var servicesRaw json.RawMessage
	err = c.Row(`WITH hit AS (
  SELECT b.service_id,bool_or(a.verdict='confirmed') AS confirmed,bool_or(a.verdict IN ('confirmed','suspected')) AS likely
  FROM assessment a JOIN build b ON b.revision_id=a.revision_id
  WHERE a.vulnerability_id=$2 AND a.superseded_at IS NULL AND a.verdict IN ('confirmed','suspected','undetermined')
  GROUP BY b.service_id
),
matter AS (
  SELECT service_id,bool_or(closed_at IS NULL) AS open,bool_or(closed_at IS NULL AND environment_id IS NOT NULL) AS production
  FROM alert WHERE vulnerability_id=$2 GROUP BY service_id
),
visible AS MATERIALIZED (
  SELECT s.id,row_number() OVER (ORDER BY coalesce(m.production,false) DESC,coalesce(m.open,false) DESC,coalesce(h.confirmed,false) DESC,coalesce(h.likely,false) DESC,lower(s.name) COLLATE "C",s.id) AS place
  FROM visible_services($1) s LEFT JOIN hit h ON h.service_id=s.id LEFT JOIN matter m ON m.service_id=s.id
  WHERE h.service_id IS NOT NULL OR m.service_id IS NOT NULL
),
batch AS (SELECT * FROM visible WHERE place<=$3)
SELECT (SELECT count(*) FROM visible),
 coalesce((SELECT jsonb_agg(jsonb_build_object(
  'service',jsonb_build_object('id',s.id,'name',s.name),
  'project',jsonb_build_object('id',p.id,'name',p.name),
  'team',CASE WHEN t.id IS NOT NULL THEN jsonb_build_object('id',t.id,'name',t.name) END,
  'alerts',(SELECT coalesce(jsonb_agg(item ORDER BY closed,id DESC),'[]') FROM (SELECT a.id,a.closed_at IS NOT NULL AS closed,`+alerts.Line+` AS item
    FROM alert a`+alerts.LineTables+`WHERE a.service_id=batch.id AND a.vulnerability_id=$2 AND a.state<>'promoted' ORDER BY a.closed_at IS NOT NULL,a.id DESC LIMIT 10) x),
  'environments',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',e.id,'name',e.name,'production',e.production,'state',e.state,'completeAt',e.complete_at,'versions',`+envVersionsSQL+`) ORDER BY e.production DESC,e.name),'[]')
    FROM environment e WHERE e.service_id=s.id),
  'hits',(SELECT coalesce(jsonb_agg(item ORDER BY place),'[]') FROM (
    SELECT row_number() OVER (ORDER BY `+inProductionSQL+` DESC,CASE WHEN a.verdict='confirmed' AND cu.verdict='used' THEN 0 ELSE 1 END,CASE a.verdict WHEN 'confirmed' THEN 1 WHEN 'suspected' THEN 2 ELSE 3 END,b.id DESC,a.id) AS place,
    jsonb_build_object('assessmentId',a.id,'verdict',a.verdict,'reason',a.reason,'urgency',a.urgency,'exempt',b.historical AND b.retired_at IS NOT NULL,
      'build',jsonb_build_object('id',b.id,'name',b.name,'version',b.version),'sbomId',a.revision_id,
      'component',jsonb_build_object('id',o.id,'softwareId',o.software_id,'name',o.name,'version',o.version,'category',o.category),
      'path',dependency_path(o.id),'parents',(SELECT count(*) FROM dependency_edge WHERE child_id=o.id),'running',`+runningSQL+`) AS item
    FROM build b JOIN assessment a ON a.revision_id=b.revision_id AND a.superseded_at IS NULL AND a.vulnerability_id=$2 AND a.verdict IN ('confirmed','suspected','undetermined')
    JOIN component_occurrence o ON o.id=a.component_id LEFT JOIN code_usage_assessment cu ON cu.assessment_id=a.id AND cu.superseded_at IS NULL
    WHERE b.service_id=s.id ORDER BY place LIMIT $4) x),
  'totalHits',(SELECT count(*) FROM build b JOIN assessment a ON a.revision_id=b.revision_id AND a.superseded_at IS NULL AND a.vulnerability_id=$2 AND a.verdict IN ('confirmed','suspected','undetermined') WHERE b.service_id=s.id)
 ) ORDER BY batch.place) FROM batch JOIN service s ON s.id=batch.id JOIN project p ON p.id=s.project_id LEFT JOIN team t ON t.id=s.owner_id),'[]')`,
		c.AccountID, vulnID, maxReportServices, maxHitsPerService).Scan(&totalServices, &servicesRaw)
	if err != nil {
		return nil, err
	}
	var services []ReportServiceImpact
	if err := json.Unmarshal(servicesRaw, &services); err != nil {
		return nil, err
	}

	var unlistedRaw json.RawMessage
	err = c.Row(`SELECT coalesce(jsonb_agg(item ORDER BY place),'[]') FROM (
  SELECT row_number() OVER (ORDER BY `+inProductionSQL+` DESC,lower(s.name) COLLATE "C",b.id DESC,a.id) AS place,
  jsonb_build_object(
   'service',jsonb_build_object('id',s.id,'name',s.name),
   'build',jsonb_build_object('id',b.id,'name',b.name,'version',b.version),
   'sbomId',a.revision_id,
   'component',o.name||coalesce(' '||nullif(o.version,''),''),
   'reason','unlisted_version'
  ) AS item
  FROM visible_services($1) s
  JOIN build b ON b.service_id=s.id
  JOIN assessment a ON a.revision_id=b.revision_id AND a.superseded_at IS NULL AND a.vulnerability_id=$2 AND a.verdict='undetermined' AND a.reason='unlisted_version'
  JOIN component_occurrence o ON o.id=a.component_id
  ORDER BY place LIMIT $3
 ) x`, c.AccountID, vulnID, maxUnlistedUnknownBuilds+1).Scan(&unlistedRaw)
	if err != nil {
		return nil, err
	}
	var unlisted []ReportUnlistedBuild
	if err := json.Unmarshal(unlistedRaw, &unlisted); err != nil {
		return nil, err
	}

	var cuEntriesRaw json.RawMessage
	err = c.Row(`SELECT coalesce(jsonb_agg(item ORDER BY place),'[]') FROM (
  SELECT row_number() OVER (ORDER BY `+inProductionSQL+` DESC,CASE cu.verdict WHEN 'used' THEN 1 WHEN 'possibly_used' THEN 2 WHEN 'pending' THEN 3 WHEN 'undetermined' THEN 4 WHEN 'not_used' THEN 5 ELSE 6 END,lower(s.name) COLLATE "C",b.id DESC,a.id) AS place,
  jsonb_build_object(
   'service',jsonb_build_object('id',s.id,'name',s.name),
   'build',jsonb_build_object('id',b.id,'name',b.name,'version',b.version),
   'assessmentId',a.id,
   'component',o.name||coalesce(' '||nullif(o.version,''),''),
   'source',`+alerts.SourceCoordinatesSQL("b")+`,
   'codeUsage',`+alerts.CodeUsageSelectSQL("cu", "b")+`
  ) AS item
  FROM visible_services($1) s
  JOIN build b ON b.service_id=s.id
  JOIN assessment a ON a.revision_id=b.revision_id AND a.superseded_at IS NULL AND a.vulnerability_id=$2 AND a.verdict='confirmed'
  JOIN component_occurrence o ON o.id=a.component_id
  LEFT JOIN code_usage_assessment cu ON cu.assessment_id=a.id AND cu.superseded_at IS NULL
  ORDER BY place LIMIT $3
 ) x`, c.AccountID, vulnID, maxCodeUsageEntries+1).Scan(&cuEntriesRaw)
	if err != nil {
		return nil, err
	}
	var cuEntries []ReportCodeUsageEntry
	if err := json.Unmarshal(cuEntriesRaw, &cuEntries); err != nil {
		return nil, err
	}

	truncated := vulnTruncated || totalServices > maxReportServices
	for _, svc := range services {
		if svc.TotalHits > maxHitsPerService {
			truncated = true
			break
		}
	}
	if len(unlisted) > maxUnlistedUnknownBuilds {
		unlisted = unlisted[:maxUnlistedUnknownBuilds]
		truncated = true
	}
	if len(cuEntries) > maxCodeUsageEntries {
		cuEntries = cuEntries[:maxCodeUsageEntries]
		truncated = true
	}

	rep := VulnerabilityReport{
		GeneratedAt:   time.Now().UTC(),
		Truncated:     truncated,
		TotalServices: totalServices,
		Vulnerability: vuln,
		Stage1: VulnerabilityReportStage1{
			Services:              services,
			UnlistedUnknownBuilds: unlisted,
		},
		Stage2: ReportStage2{
			Surfaces:         surfaces,
			CodeUsageEntries: cuEntries,
		},
	}

	switch format {
	case "markdown":
		return identity.Attachment{
			ContentType: "text/markdown; charset=utf-8",
			Filename:    fmt.Sprintf("pointer-%s-impact-report.md", vuln.Key),
			Body:        renderVulnerabilityMarkdown(rep),
		}, nil
	case "pdf":
		pdfBytes, err := renderVulnerabilityPDF(rep)
		if err != nil {
			return nil, err
		}
		return identity.Attachment{
			ContentType: "application/pdf",
			Filename:    fmt.Sprintf("pointer-%s-impact-report.pdf", vuln.Key),
			Body:        pdfBytes,
		}, nil
	default:
		return rep, nil
	}
}

func alertReport(c *identity.Call) (any, error) {
	format, err := parseFormat(c)
	if err != nil {
		return nil, err
	}
	var serviceID, vulnID int64
	var envID *int64
	var state string
	var alertRaw, versionsRaw, cuRaw json.RawMessage
	err = c.Row(`SELECT a.service_id,a.vulnerability_id,a.environment_id,a.state,
 jsonb_build_object(
  'id',a.id,
  'kind',CASE WHEN a.environment_id IS NULL THEN 'build' ELSE 'production' END,
  'state',a.state,
  'standing',a.standing,
  'urgency',a.urgency,
  'score',a.score::float8,
  'severity',`+alerts.SeveritySQL+`,
  'immediate',a.urgency='immediate',
  'kev',a.kev,
  'codeUsageVerdict',`+alerts.CodeUsageVerdictSQL+`,
  'openedAt',a.opened_at,
  'closedAt',a.closed_at,
  'acceptedUntil',a.accepted_until,
  'service',jsonb_build_object('id',s.id,'name',s.name),
  'project',jsonb_build_object('id',p.id,'name',p.name),
  'team',CASE WHEN t.id IS NOT NULL THEN jsonb_build_object('id',t.id,'name',t.name) END,
  'environment',CASE WHEN e.id IS NOT NULL THEN jsonb_build_object('id',e.id,'name',e.name,'state',e.state,'completeAt',e.complete_at) END,
  'assignee',CASE WHEN u.id IS NOT NULL THEN jsonb_build_object('id',u.id,'name',u.name) END,
  'blockers','[]'::jsonb,
  'conflicts',coalesce(e.conflicts,'[]'::jsonb),
  'requests',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',r.id,'builds',(SELECT coalesce(jsonb_agg(name ORDER BY id),'[]') FROM build WHERE id=ANY(r.builds)),'rationale',r.rationale,
    'expiresAt',r.expires_at,'requestedBy',jsonb_build_object('id',q.id,'name',q.name),'requestedAt',r.requested_at,'decision',r.decision,
    'decidedBy',CASE WHEN dw.id IS NOT NULL THEN jsonb_build_object('id',dw.id,'name',dw.name) END,'decidedAt',r.decided_at,'reason',r.reason) ORDER BY r.id DESC),'[]')
   FROM risk_request r JOIN account q ON q.id=r.requested_by LEFT JOIN account dw ON dw.id=r.decided_by WHERE r.alert_id=a.id),
  'activities',(SELECT coalesce(jsonb_agg(act ORDER BY id DESC),'[]') FROM (SELECT t2.id,jsonb_build_object('id',t2.id,'action',t2.action,'from',t2.from_state,'to',t2.to_state,
    'actor',CASE WHEN ap.id IS NOT NULL THEN jsonb_build_object('id',ap.id,'name',ap.name) END,'note',t2.note,'detail',t2.detail,'at',t2.created_at) AS act
    FROM alert_activity t2 LEFT JOIN account ap ON ap.id=t2.account_id WHERE t2.alert_id=a.id ORDER BY t2.id DESC LIMIT $3) acts)
 ),
 (SELECT coalesce(jsonb_agg(jsonb_build_object(
   'id',b.id,'name',b.name,'version',b.version,'state',x.state,'changedAt',x.changed_at,'sbomId',b.revision_id,
   'count',d.instances,'status',d.status,
   'assessment',CASE WHEN w.id IS NOT NULL THEN jsonb_build_object(
    'id',w.id,'verdict',w.verdict,'reason',w.reason,'component',o.name||coalesce(' '||nullif(o.version,''),''),
    'path',dependency_path(o.id),'parents',(SELECT count(*) FROM dependency_edge WHERE child_id=o.id),'running',`+runningSQL+`
   ) END
  ) ORDER BY x.state,b.id),'[]')
  FROM alert_version x JOIN build b ON b.id=x.build_id
  LEFT JOIN deployed_version d ON d.environment_id=a.environment_id AND d.build_name=b.name
  LEFT JOIN assessment w ON w.id=x.assessment_id
  LEFT JOIN component_occurrence o ON o.id=w.component_id
  WHERE x.alert_id=a.id),
 (SELECT coalesce(jsonb_agg(cu_item ORDER BY ord),'[]') FROM (
  SELECT row_number() OVER (ORDER BY x.state,b.id) AS ord,
  jsonb_build_object(
   'service',jsonb_build_object('id',s.id,'name',s.name),
   'build',jsonb_build_object('id',b.id,'name',b.name,'version',b.version),
   'assessmentId',w.id,
   'component',o.name||coalesce(' '||nullif(o.version,''),''),
   'source',`+alerts.SourceCoordinatesSQL("b")+`,
   'codeUsage',`+alerts.CodeUsageSelectSQL("cu", "b")+`
  ) AS cu_item
  FROM alert_version x JOIN build b ON b.id=x.build_id
  JOIN assessment w ON w.id=x.assessment_id
  JOIN component_occurrence o ON o.id=w.component_id
  LEFT JOIN code_usage_assessment cu ON cu.assessment_id=w.id AND cu.superseded_at IS NULL
  WHERE x.alert_id=a.id
  ORDER BY x.state,b.id LIMIT $4) cu_rows)
 FROM alert a
 JOIN visible_services($1) vs ON vs.id=a.service_id
 JOIN service s ON s.id=a.service_id
 JOIN project p ON p.id=s.project_id
 LEFT JOIN team t ON t.id=s.owner_id
 LEFT JOIN environment e ON e.id=a.environment_id
 LEFT JOIN account u ON u.id=a.assignee_id
 WHERE a.id=$2`, c.AccountID, c.ID(), maxAlertActivities, maxCodeUsageEntries).Scan(&serviceID, &vulnID, &envID, &state, &alertRaw, &versionsRaw, &cuRaw)
	if err != nil {
		return nil, err
	}
	var alertObj ReportAlert
	if err := json.Unmarshal(alertRaw, &alertObj); err != nil {
		return nil, err
	}
	blockers, err := alerts.LoadBlockers(c, c.Tx, serviceID, vulnID, c.ID(), state)
	if err != nil {
		return nil, err
	}
	if blockers == nil {
		blockers = []alerts.Blocker{}
	}
	alertObj.Blockers = blockers

	var versions []ReportAlertVersion
	if err := json.Unmarshal(versionsRaw, &versions); err != nil {
		return nil, err
	}
	var cuEntries []ReportCodeUsageEntry
	if err := json.Unmarshal(cuRaw, &cuEntries); err != nil {
		return nil, err
	}

	unlisted := []ReportUnlistedBuild{}
	if envID != nil {
		var unlistedRaw json.RawMessage
		err = c.Row(`SELECT coalesce(jsonb_agg(jsonb_build_object(
   'service',jsonb_build_object('id',s.id,'name',s.name),
   'build',jsonb_build_object('id',b.id,'name',b.name,'version',b.version),
   'sbomId',b.revision_id,
   'component',o.name||coalesce(' '||nullif(o.version,''),''),
   'reason','unlisted_version'
  ) ORDER BY b.id,w.id),'[]')
  FROM deployed_version d
  JOIN environment e ON e.id=d.environment_id
  JOIN service s ON s.id=e.service_id
  JOIN build b ON b.service_id=s.id AND b.name=d.build_name
  JOIN sbom_revision r ON r.id=b.revision_id AND r.matched_at IS NOT NULL
  JOIN assessment w ON w.revision_id=r.id AND w.superseded_at IS NULL AND w.vulnerability_id=$2 AND w.verdict='undetermined' AND w.reason='unlisted_version'
  JOIN component_occurrence o ON o.id=w.component_id
  WHERE d.environment_id=$1`, *envID, vulnID).Scan(&unlistedRaw)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(unlistedRaw, &unlisted); err != nil {
			return nil, err
		}
	}

	vuln, _, err := loadVulnerability(c, vulnID)
	if err != nil {
		return nil, err
	}
	surfaces, err := loadSurfaces(c, vulnID)
	if err != nil {
		return nil, err
	}

	rep := AlertReport{
		GeneratedAt:   time.Now().UTC(),
		Vulnerability: vuln,
		Alert:         alertObj,
		Stage1: AlertReportStage1{
			Versions:              versions,
			UnlistedUnknownBuilds: unlisted,
		},
		Stage2: ReportStage2{
			Surfaces:         surfaces,
			CodeUsageEntries: cuEntries,
		},
	}

	switch format {
	case "markdown":
		return identity.Attachment{
			ContentType: "text/markdown; charset=utf-8",
			Filename:    fmt.Sprintf("pointer-alert-%d-%s-report.md", alertObj.ID, vuln.Key),
			Body:        renderAlertMarkdown(rep),
		}, nil
	case "pdf":
		pdfBytes, err := renderAlertPDF(rep)
		if err != nil {
			return nil, err
		}
		return identity.Attachment{
			ContentType: "application/pdf",
			Filename:    fmt.Sprintf("pointer-alert-%d-%s-report.pdf", alertObj.ID, vuln.Key),
			Body:        pdfBytes,
		}, nil
	default:
		return rep, nil
	}
}
