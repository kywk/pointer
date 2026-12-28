// Package overview composes the home page. It asks what the reader should do
// first, within the services that this reader may see, and works without any
// inventory from public intelligence alone.
package overview

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/alerts"
	"pointer/server/internal/coordinate"
	"pointer/server/internal/identity"
	"pointer/server/internal/intelligence"
)

func Register(m *http.ServeMux, auth *identity.Server) {
	auth.Route(m, "GET", "overview", "member", 0, overview)
}

// overview serves the security team a view of the whole company and everybody
// else one of their own services. The other view's sections are null.
func overview(c *identity.Call) (any, error) {
	security := c.Has("security_admin")
	out := map[string]any{"role": "team", "teams": nil, "expiring": nil, "upgrades": nil, "progress": nil}
	read := func(section, query string, args ...any) error {
		var value any
		err := c.Row(query, args...).Scan(&value)
		out[section] = value
		return err
	}
	sections := [][2]string{{"alerts", todo}, {"inventory", inventory}, {"unconfirmed", unconfirmed}, {"sources", sources}}
	if security {
		out["role"] = "security"
		sections = append(sections, [2]string{"teams", teams}, [2]string{"expiring", expiring}, [2]string{"news", major})
	} else {
		sections = append(sections, [2]string{"progress", progress}, [2]string{"news", related})
	}
	for _, s := range sections {
		var args []any
		switch s[0] {
		case "alerts":
			args = []any{c.AccountID, security}
		case "inventory", "progress", "expiring":
			args = []any{c.AccountID}
		case "news":
			if !security {
				args = []any{c.AccountID}
			}
		}
		if err := read(s[0], s[1], args...); err != nil {
			return nil, err
		}
	}
	var layers map[string]any
	if err := c.Row(layerMetrics, c.AccountID).Scan(&layers); err != nil {
		return nil, err
	}
	out["funnel"], out["severityBands"] = layers["funnel"], layers["severityBands"]
	healthVal, err := buildHealth(c, out["inventory"], out["sources"])
	if err != nil {
		return nil, err
	}
	out["health"] = healthVal
	if security {
		return out, nil
	}
	// Without an inventory nothing is related yet, so the major news stands in.
	if out["news"] == nil {
		if err := read("news", major); err != nil {
			return nil, err
		}
	}
	out["upgrades"], err = upgrades(c)
	return out, err
}

type healthIssue struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Target   string `json:"target"`
}

func intVal(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int64:
		return int(n)
	case int:
		return n
	default:
		return 0
	}
}

func buildHealth(c *identity.Call, invRaw, srcRaw any) (map[string]any, error) {
	var agentMode string
	var agentUndetermined, agentFailed int
	err := c.Row(`SELECT
  (SELECT mode FROM reachability_setting),
  (SELECT count(*) FROM visible_services($1) s
   JOIN build b ON b.service_id=s.id AND b.retired_at IS NULL AND NOT b.historical
   JOIN assessment a ON a.revision_id=b.revision_id AND a.superseded_at IS NULL
   JOIN code_usage_assessment cu ON cu.assessment_id=a.id AND cu.superseded_at IS NULL
   WHERE cu.verdict='undetermined'),
  (SELECT count(*) FROM visible_services($1) s
   JOIN build b ON b.service_id=s.id
   JOIN code_usage_assessment cu ON cu.build_id=b.id AND cu.superseded_at IS NULL
   JOIN analysis_job j ON j.code_usage_id=cu.id
   WHERE j.status IN ('failed','timed_out') AND coalesce(j.finished_at,j.created_at)>now()-interval '24 hours')`,
		c.AccountID).Scan(&agentMode, &agentUndetermined, &agentFailed)
	if err != nil {
		return nil, err
	}
	inv, _ := invRaw.(map[string]any)
	src, _ := srcRaw.(map[string]any)
	comparison, _ := inv["comparison"].(string)
	invIncomplete := intVal(inv["incomplete"])
	srcEnabled := intVal(src["enabled"])
	srcFailing := intVal(src["failing"])
	srcOffline := intVal(src["offline"])
	srcOverdueList, _ := src["overdue"].([]any)
	srcOverdue := len(srcOverdueList)

	issues := []healthIssue{}
	switch comparison {
	case "failed":
		issues = append(issues, healthIssue{Kind: "comparison", Severity: "critical", Message: "風險比對失敗，目前的判定可能不完整，系統會自動重試。", Target: "/services"})
	case "missing":
		issues = append(issues, healthIssue{Kind: "comparison", Severity: "warning", Message: "尚未匯入軟體清冊，沒有告警不代表安全。", Target: "/services"})
	case "pending":
		issues = append(issues, healthIssue{Kind: "comparison", Severity: "warning", Message: "清冊比對中，部分服務的風險尚未評估完成。", Target: "/services"})
	}
	if invIncomplete > 0 {
		issues = append(issues, healthIssue{Kind: "inventory", Severity: "warning", Message: fmt.Sprintf("有 %d 個服務的軟體清冊存在涵蓋缺口。", invIncomplete), Target: "/services"})
	}
	if srcFailing > 0 {
		issues = append(issues, healthIssue{Kind: "source", Severity: "critical", Message: fmt.Sprintf("有 %d 個公開情資來源同步失敗。", srcFailing), Target: "/sources"})
	}
	if srcOverdue > 0 {
		issues = append(issues, healthIssue{Kind: "source", Severity: "warning", Message: fmt.Sprintf("有 %d 個公開情資來源逾期未更新。", srcOverdue), Target: "/sources"})
	}
	if srcEnabled == 0 && srcOffline == 0 {
		issues = append(issues, healthIssue{Kind: "source", Severity: "warning", Message: "尚未啟用公開情資來源，且未匯入離線情資包。", Target: "/sources"})
	}
	if agentUndetermined > 0 || agentFailed > 0 {
		msg := ""
		switch {
		case agentUndetermined > 0 && agentFailed > 0:
			msg = fmt.Sprintf("有 %d 筆程式碼使用分析無法判定，且近 24 小時有 %d 筆分析工作失敗或逾時。", agentUndetermined, agentFailed)
		case agentUndetermined > 0:
			msg = fmt.Sprintf("有 %d 筆程式碼使用分析無法判定，請檢查原始碼座標或重試分析。", agentUndetermined)
		default:
			msg = fmt.Sprintf("近 24 小時有 %d 筆程式碼使用分析失敗或逾時。", agentFailed)
		}
		issues = append(issues, healthIssue{Kind: "agent", Severity: "warning", Message: msg, Target: "/assessments?codeUsage=undetermined"})
	}

	status := "healthy"
	if comparison == "failed" || srcFailing > 0 {
		status = "critical"
	} else if comparison == "missing" || comparison == "pending" || invIncomplete > 0 || srcOverdue > 0 ||
		(srcEnabled == 0 && srcOffline == 0) || agentUndetermined > 0 || agentFailed > 0 {
		status = "warning"
	}

	return map[string]any{
		"status":            status,
		"agentMode":         agentMode,
		"agentUndetermined": agentUndetermined,
		"agentFailed":       agentFailed,
		"issues":            issues,
	}, nil
}

const layerMetrics = `WITH active AS (
  SELECT a.id,a.urgency,a.score,` + alerts.CodeUsageVerdictSQL + ` AS cu
  FROM alert a WHERE a.closed_at IS NULL AND a.service_id IN (SELECT id FROM visible_services($1))
)
SELECT jsonb_build_object(
 'funnel',jsonb_build_object(
  'publicMajor',(SELECT count(*) FROM vulnerability WHERE major_at IS NOT NULL AND NOT withdrawn),
  'versionConfirmed',(SELECT count(*) FROM active),
  'used',(SELECT count(*) FROM active WHERE cu='used'),
  'possiblyUsed',(SELECT count(*) FROM active WHERE cu='possibly_used'),
  'codeUsed',(SELECT count(*) FROM active WHERE cu IN ('used','possibly_used')),
  'notUsed',(SELECT count(*) FROM active WHERE cu='not_used'),
  'pendingAnalysis',(SELECT count(*) FROM active WHERE cu IN ('pending','undetermined') OR cu IS NULL)
 ),
 'severityBands',jsonb_build_object(
  'total',(SELECT count(*) FROM active),
  'immediate',(SELECT count(*) FROM active WHERE urgency='immediate'),
  'critical',(SELECT count(*) FROM active WHERE score>=9.0),
  'high',(SELECT count(*) FROM active WHERE score>=7.0 AND score<9.0),
  'medium',(SELECT count(*) FROM active WHERE score>=4.0 AND score<7.0),
  'low',(SELECT count(*) FROM active WHERE score>0 AND score<4.0),
  'unscored',(SELECT count(*) FROM active WHERE score IS NULL OR score<=0)
 )
)`

// An accepted risk needs no action before its term ends.
const todo = `WITH mine AS (SELECT a.*,` + alerts.CodeUsageVerdictSQL + ` AS cu FROM alert a WHERE a.closed_at IS NULL AND a.state<>'accepted' AND a.service_id IN (SELECT id FROM visible_services($1)))
 SELECT jsonb_build_object('immediate',(SELECT count(*) FROM mine WHERE urgency='immediate'),'other',(SELECT count(*) FROM mine WHERE urgency<>'immediate'),
  'waiting',(SELECT count(*) FROM mine WHERE state='open' AND (urgency='immediate' OR NOT $2)),'assigned',(SELECT count(*) FROM mine WHERE assignee_id=$1),
  'items',(SELECT coalesce(jsonb_agg(` + alerts.Line + ` ORDER BY a.place),'[]') FROM (SELECT a.*,row_number() OVER (ORDER BY
   CASE
    WHEN a.urgency='immediate' AND a.cu='used' THEN 0
    WHEN a.urgency='immediate' AND (a.cu IN ('possibly_used','undetermined','pending') OR a.cu IS NULL) THEN 1
    WHEN a.urgency='immediate' AND a.cu='not_used' THEN 2
    WHEN a.urgency<>'immediate' AND a.cu='used' THEN 3
    WHEN a.urgency<>'immediate' AND (a.cu IN ('possibly_used','undetermined','pending') OR a.cu IS NULL) THEN 4
    ELSE 5
   END,a.state<>'open',a.kev DESC,a.score DESC NULLS LAST,a.opened_at,a.id) AS place
   FROM mine a WHERE a.urgency='immediate' OR NOT $2 ORDER BY place LIMIT 5) a` + alerts.LineTables + `))`

// The newest inventory of each service that may still run counts.
const inventory = `WITH mine AS (SELECT s.id,s.name,n.* FROM visible_services($1) s LEFT JOIN LATERAL (SELECT b.name AS build,b.version,r.id AS sbom,r.created_at,
   (SELECT coalesce(jsonb_agg(x->'category'),'[]') FROM jsonb_array_elements(r.coverage) x WHERE x->>'state'<>'listed') AS gaps
   FROM build b JOIN sbom_revision r ON r.id=b.revision_id WHERE b.service_id=s.id AND b.retired_at IS NULL AND NOT b.historical ORDER BY r.created_at DESC,r.id DESC LIMIT 1) n ON true),
 compared AS MATERIALIZED (SELECT comparison_state(ARRAY(SELECT id FROM mine)) AS state)
 SELECT jsonb_build_object('services',(SELECT count(*) FROM mine),'missing',(SELECT count(*) FROM mine WHERE sbom IS NULL),'incomplete',(SELECT count(*) FROM mine WHERE gaps<>'[]'),
  'assessed',(SELECT state='done' FROM compared),'comparison',(SELECT state FROM compared),
  'items',(SELECT coalesce(jsonb_agg(item ORDER BY place),'[]') FROM (SELECT row_number() OVER (ORDER BY sbom IS NOT NULL,gaps='[]',created_at,id) AS place,
   jsonb_build_object('service',jsonb_build_object('id',id,'name',name),'build',build,'version',version,'sbomId',sbom,'updatedAt',created_at,'gaps',coalesce(gaps,'[]')) AS item FROM mine ORDER BY place LIMIT 5) x))`

const unconfirmed = `WITH waiting AS MATERIALIZED (SELECT id,at,exploitation FROM article WHERE at>now()-interval '14 days' AND unconfirmed)
 SELECT jsonb_build_object('total',(SELECT count(*) FROM waiting),'items',(SELECT coalesce(jsonb_agg(` + intelligence.ArticleItem + ` ORDER BY x.exploitation DESC,x.at DESC,x.id DESC),'[]')
  FROM (SELECT * FROM waiting ORDER BY exploitation DESC,at DESC,id DESC LIMIT 5) x JOIN article n ON n.id=x.id))`

const sources = `WITH s AS (` + intelligence.SourceState + `)
 SELECT jsonb_build_object('enabled',(SELECT count(*) FROM s WHERE enabled),'failing',(SELECT count(*) FROM s WHERE enabled AND failures>0),
  'overdue',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',id,'name',name,'lastSuccess',last_success,'failures',failures) ORDER BY id),'[]') FROM s WHERE overdue),
  'latest',(SELECT max(last_success) FROM s WHERE enabled),
  'offline',(SELECT count(*) FROM s WHERE offline),'imported',(SELECT max(imported_at) FROM s WHERE offline),'collected',(SELECT min(collected_at) FROM s WHERE offline))`

// Accepted risks are still unfixed. Services without a team stay visible.
const teams = `SELECT coalesce(jsonb_agg(item ORDER BY place),'[]') FROM (SELECT row_number() OVER (ORDER BY immediate DESC,unfinished DESC,id) AS place,
  jsonb_build_object('team',CASE WHEN id IS NOT NULL THEN jsonb_build_object('id',id,'name',name) END,'unfinished',unfinished,'immediate',immediate,'waiting',waiting,'accepted',accepted,'before',before,'oldest',oldest) AS item
  FROM (SELECT t.id,t.name,count(*) FILTER (WHERE a.closed_at IS NULL) AS unfinished,count(*) FILTER (WHERE a.closed_at IS NULL AND a.urgency='immediate') AS immediate,
    count(*) FILTER (WHERE a.state='open') AS waiting,count(*) FILTER (WHERE a.state='accepted') AS accepted,min(a.opened_at) FILTER (WHERE a.closed_at IS NULL) AS oldest,
    count(*) FILTER (WHERE a.opened_at<now()-interval '7 days' AND (a.closed_at IS NULL OR a.closed_at>=now()-interval '7 days')) AS before
   FROM alert a JOIN service s ON s.id=a.service_id AND s.disabled_at IS NULL LEFT JOIN team t ON t.id=s.owner_id GROUP BY t.id) g WHERE unfinished+before>0 ORDER BY place LIMIT 50) x`

const expiring = `WITH due AS (SELECT a.* FROM alert a WHERE a.state='accepted' AND a.accepted_until<now()+interval '14 days' AND a.service_id IN (SELECT id FROM visible_services($1)))
 SELECT jsonb_build_object('total',(SELECT count(*) FROM due),'items',(SELECT coalesce(jsonb_agg(item ORDER BY until,id),'[]') FROM (SELECT a.id,a.accepted_until AS until,` +
	alerts.Line + ` AS item FROM due a` + alerts.LineTables + `ORDER BY a.accepted_until,a.id LIMIT 5) x))`

const progress = `WITH mine AS (SELECT a.* FROM alert a WHERE a.closed_at IS NULL AND a.service_id IN (SELECT id FROM visible_services($1)))
 SELECT jsonb_build_object('states',(SELECT coalesce(jsonb_object_agg(state,n),'{}') FROM (SELECT state,count(*) AS n FROM mine GROUP BY state) x),
  'items',(SELECT coalesce(jsonb_agg(` + alerts.Line + `||jsonb_build_object(
   'affected',(SELECT coalesce(jsonb_agg(b.name ORDER BY b.id),'[]') FROM alert_version x JOIN build b ON b.id=x.build_id WHERE x.alert_id=a.id AND x.state='affected'),
   'exited',(SELECT coalesce(jsonb_agg(b.name ORDER BY b.id),'[]') FROM alert_version x JOIN build b ON b.id=x.build_id WHERE x.alert_id=a.id AND x.state='exited')) ORDER BY a.place),'[]')
   FROM (SELECT a.*,row_number() OVER (ORDER BY a.state<>'fixed',a.urgency<>'immediate',a.opened_at,a.id) AS place FROM mine a WHERE a.state IN ('working','fixed') ORDER BY place LIMIT 5) a` + alerts.LineTables + `))`

const major = `SELECT jsonb_build_object('kind','major','vulnerabilities',(SELECT coalesce(jsonb_agg(` + intelligence.VulnerabilityItem + ` ORDER BY v.major_at DESC,v.id DESC),'[]')
   FROM (SELECT * FROM vulnerability WHERE major_at>now()-interval '7 days' ORDER BY major_at DESC,id DESC LIMIT 5) v),
  'articles',(SELECT coalesce(jsonb_agg(` + intelligence.ArticleItem + ` ORDER BY n.at DESC,n.id DESC),'[]') FROM (SELECT * FROM article n WHERE n.at>now()-interval '7 days' AND NOT n.withdrawn AND NOT n.unconfirmed
    AND EXISTS(SELECT FROM document_vulnerability l JOIN vulnerability v ON v.id=l.vulnerability_id WHERE l.document_id=n.id AND v.major_at IS NOT NULL) ORDER BY n.at DESC,n.id DESC LIMIT 5) n))`

// Related means that an inventory in use holds a component which the
// vulnerability may affect.
const related = `WITH used AS MATERIALIZED (SELECT DISTINCT x.vulnerability_id AS id FROM build b JOIN assessment x ON x.revision_id=b.revision_id AND x.superseded_at IS NULL AND x.verdict IN ('confirmed','suspected')
   WHERE b.retired_at IS NULL AND b.service_id IN (SELECT id FROM visible_services($1)))
 SELECT CASE WHEN EXISTS(SELECT FROM used) THEN jsonb_build_object('kind','related','vulnerabilities',(SELECT jsonb_agg(` + intelligence.VulnerabilityItem + ` ORDER BY v.noted_at DESC,v.id DESC)
   FROM (SELECT v.* FROM used JOIN vulnerability v USING(id) ORDER BY v.noted_at DESC,v.id DESC LIMIT 5) v),
  'articles',(SELECT coalesce(jsonb_agg(` + intelligence.ArticleItem + ` ORDER BY n.at DESC,n.id DESC),'[]') FROM (SELECT * FROM article n WHERE NOT n.withdrawn
    AND n.id IN (SELECT l.document_id FROM document_vulnerability l JOIN used ON used.id=l.vulnerability_id) ORDER BY n.at DESC,n.id DESC LIMIT 5) n)) END`

type service struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// upgrade is one component version in use with all that affects it.
type upgrade struct {
	Name            string    `json:"name"`
	Version         string    `json:"version"`
	Package         string    `json:"package"`
	Services        []service `json:"services"`
	Vulnerabilities int       `json:"vulnerabilities"`
	Unfixed         int       `json:"unfixed"`
	Score           *float64  `json:"score"`
	KEV             bool      `json:"kev"`
	// The first version that no known problem of this component affects. Null
	// means that no source names a repaired version that can be compared.
	Target *string `json:"target"`

	fixes map[int64]string
	seen  map[int64]bool
}

// upgrades lists the components behind the open alerts, worst first. Sources
// can name different repairs of one problem, so the later one counts.
func upgrades(c *identity.Call) (any, error) {
	rows, err := c.Tx.Query(c, `SELECT o.name,o.version,coalesce(o.package_key,o.product_key,''),s.id,s.name,a.vulnerability_id,x.score::float8,x.kev,
  ARRAY(SELECT DISTINCT e->'span'->>'before' FROM jsonb_array_elements(x.evidence) e WHERE e->>'role'='affected' AND e->'span'->>'before' IS NOT NULL)
 FROM alert a JOIN visible_services($1) s ON s.id=a.service_id JOIN alert_version w ON w.alert_id=a.id AND w.state='affected' JOIN build b ON b.id=w.build_id
 JOIN assessment x ON x.revision_id=b.revision_id AND x.vulnerability_id=a.vulnerability_id AND x.superseded_at IS NULL AND x.verdict='confirmed'
 JOIN component_occurrence o ON o.id=x.component_id WHERE a.closed_at IS NULL AND a.state<>'accepted' ORDER BY s.name,a.id`, c.AccountID)
	if err != nil {
		return nil, err
	}
	type position struct{ name, version, key string }
	found, order := map[position]*upgrade{}, []*upgrade{}
	var at position
	var s service
	var vulnerability int64
	var score *float64
	var kev bool
	var fixes []string
	_, err = pgx.ForEachRow(rows, []any{&at.name, &at.version, &at.key, &s.ID, &s.Name, &vulnerability, &score, &kev, &fixes}, func() error {
		u := found[at]
		if u == nil {
			u = &upgrade{Name: at.name, Version: at.version, Package: at.key, fixes: map[int64]string{}, seen: map[int64]bool{}}
			found[at], order = u, append(order, u)
		}
		if !slices.Contains(u.Services, s) {
			u.Services = append(u.Services, s)
		}
		if score != nil && (u.Score == nil || *score > *u.Score) {
			u.Score = score
		}
		u.KEV, u.seen[vulnerability] = u.KEV || kev, true
		for _, fix := range fixes {
			if later(at.key, fix, u.fixes[vulnerability]) {
				u.fixes[vulnerability] = fix
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, u := range order {
		u.Vulnerabilities, u.Unfixed = len(u.seen), len(u.seen)-len(u.fixes)
		target := ""
		for _, fix := range u.fixes {
			if later(u.Package, fix, target) {
				target = fix
			}
		}
		if target != "" {
			u.Target = &target
		}
	}
	slices.SortStableFunc(order, func(a, b *upgrade) int {
		value := func(u *upgrade) float64 {
			if u.Score == nil {
				return -1
			}
			return *u.Score
		}
		if a.KEV != b.KEV {
			if a.KEV {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(value(b), value(a)), cmp.Compare(b.Vulnerabilities, a.Vulnerabilities), cmp.Compare(a.Name, b.Name))
	})
	return map[string]any{"total": len(order), "items": order[:min(len(order), 5)]}, nil
}

// later reports whether a repair comes after the one known so far. Versions
// without an order are never offered as a target.
func later(key, fix, known string) bool {
	if known == "" {
		known = fix
		order, err := coordinate.Compare(key, fix, known)
		return err == nil && order == 0
	}
	order, err := coordinate.Compare(key, fix, known)
	return err == nil && order > 0
}
