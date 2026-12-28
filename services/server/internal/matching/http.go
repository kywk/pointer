package matching

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/alerts"
	"pointer/server/internal/identity"
	"pointer/server/internal/intelligence"
	"pointer/server/internal/inventory"
	"pointer/server/internal/platform"
)

// Register adds the assessment endpoints. Totals and items cover only the
// services that the caller may see.
func Register(m *http.ServeMux, auth *identity.Server) {
	auth.Route(m, "GET", "assessments", "member", 0, assessments)
	auth.Route(m, "GET", "assessments/{id}", "member", 0, assessment)
	auth.Route(m, "POST", "assessments/{id}/reviews", "security", 8<<10, reviewAssessment)
	auth.Route(m, "POST", "assessments/reviews", "security", 8<<10, reviewAssessments)
}

// A build is exempt from alerts only with both the historical label and proof
// that it stopped running. The judgement itself is kept.
const assessmentItem = `jsonb_build_object('id',a.id,'verdict',a.verdict,'reason',a.reason,'disputed',a.disputed,'urgency',a.urgency,
 'score',a.score,'kev',a.kev,'category',a.category,'exempt',b.historical AND b.retired_at IS NOT NULL,'createdAt',a.created_at,
 'current',a.superseded_at IS NULL AND b.revision_id=a.revision_id,
 'codeUsageVerdict',cu.verdict,
 'service',jsonb_build_object('id',s.id,'name',s.name),'build',jsonb_build_object('id',b.id,'name',b.name,'version',b.version),'sbomId',a.revision_id,
 'component',CASE WHEN c.id IS NOT NULL THEN jsonb_build_object('id',c.id,'name',c.name,'version',c.version,'purl',c.purl) END,
 'vulnerability',CASE WHEN v.id IS NOT NULL THEN jsonb_build_object('id',v.id,'key',v.key) END)`

const assessmentTables = ` FROM assessment a JOIN sbom_revision r ON r.id=a.revision_id JOIN build b ON b.id=r.build_id JOIN service s ON s.id=b.service_id
 LEFT JOIN component_occurrence c ON c.id=a.component_id LEFT JOIN vulnerability v ON v.id=a.vulnerability_id
 LEFT JOIN code_usage_assessment cu ON cu.assessment_id=a.id AND cu.superseded_at IS NULL `

func assessments(c *identity.Call) (any, error) {
	f := c.Filter(`SELECT a.id FROM build b JOIN assessment a ON a.revision_id=b.revision_id AND a.superseded_at IS NULL
 WHERE b.service_id IN (SELECT id FROM visible_services($1))`, c.AccountID)
	f.Add("service", "b.service_id::text=$?")
	f.Add("sbom", "a.revision_id::text=$?")
	f.Add("verdict", "a.verdict=$?")
	f.Add("reason", "a.reason=$?")
	f.Add("urgency", "a.urgency=$?")
	verdicts, includeUnanalyzed, err := alerts.ParseCodeUsageFilter(c.Req.URL.Query().Get("codeUsage"))
	if err != nil {
		return nil, err
	}
	switch {
	case len(verdicts) > 0 && includeUnanalyzed:
		f.Args = append(f.Args, verdicts)
		f.Query += fmt.Sprintf(" AND (EXISTS(SELECT FROM code_usage_assessment cu WHERE cu.assessment_id=a.id AND cu.superseded_at IS NULL AND cu.verdict=ANY($%d::text[])) OR NOT EXISTS(SELECT FROM code_usage_assessment cu WHERE cu.assessment_id=a.id AND cu.superseded_at IS NULL))", len(f.Args))
	case len(verdicts) > 0:
		f.Args = append(f.Args, verdicts)
		f.Query += fmt.Sprintf(" AND EXISTS(SELECT FROM code_usage_assessment cu WHERE cu.assessment_id=a.id AND cu.superseded_at IS NULL AND cu.verdict=ANY($%d::text[]))", len(f.Args))
	case includeUnanalyzed:
		f.Query += " AND NOT EXISTS(SELECT FROM code_usage_assessment cu WHERE cu.assessment_id=a.id AND cu.superseded_at IS NULL)"
	}
	if q := strings.TrimSpace(c.Req.URL.Query().Get("q")); q != "" {
		f.Args = append(f.Args, intelligence.Names(q), q)
		f.Query += fmt.Sprintf(` AND (a.vulnerability_id=ANY(ARRAY(SELECT id FROM vulnerability WHERE key=ANY($%[1]d) UNION SELECT vulnerability_id FROM vulnerability_alias WHERE alias=ANY($%[1]d)))
  OR strpos(a.component_name_lower,lower($%[2]d::text))>0)`, len(f.Args)-1, len(f.Args))
	}
	return c.Newest(f.Query, "SELECT "+assessmentItem+assessmentTables+"WHERE a.id=batch.id", f.Args...)
}

func assessment(c *identity.Call) (any, error) {
	var item map[string]any
	var component *int64
	err := c.Row("SELECT "+assessmentItem+`||jsonb_build_object('canWork',vs.can_work,'ruleVersion',a.rule_version,'supersededAt',a.superseded_at,'closedReason',a.closed_reason,
 'codeUsage',`+alerts.CodeUsageSelectSQL("cu", "b")+`,
 'evidence',(SELECT coalesce(jsonb_agg(jsonb_build_object('role',e->>'role','reason',e->>'reason','package',e->>'package','span',e->'span',
   'document',CASE WHEN d.id IS NOT NULL THEN jsonb_build_object('id',d.id,'title',coalesce(x.title,y.title),'url',coalesce(x.url,y.url),
     'revision',x.id,'modifiedAt',x.modified_at,'current',x.id IS NULL OR x.id=d.revision_id,'source',p.name,'trust',p.trust,'origins',coalesce(x.origins,y.origins)) END,
   'score',CASE WHEN w.id IS NOT NULL THEN jsonb_build_object('base',w.base,'cvss',w.cvss,'vector',w.vector,'origin',w.origin) END,
   'reviewId',(e->>'review')::bigint) ORDER BY n),'[]')
  FROM jsonb_array_elements(a.evidence) WITH ORDINALITY AS t(e,n) LEFT JOIN document d ON d.id=(e->>'document')::bigint
  LEFT JOIN document_revision x ON x.id=(e->>'revision')::bigint LEFT JOIN document_revision y ON y.id=d.revision_id LEFT JOIN source p ON p.id=d.source_id
  LEFT JOIN score_revision w ON w.id=(e->>'score')::bigint),
 'scores',(SELECT coalesce(jsonb_agg(jsonb_build_object('base',w.base,'cvss',w.cvss,'vector',w.vector,'origin',w.origin,'source',p.name,'trust',p.trust,
   'package',w.package_key,'documentId',d.id) ORDER BY w.base DESC,w.id),'[]') FROM document_vulnerability l JOIN document d ON d.id=l.document_id
   JOIN document_revision x ON x.id=d.revision_id AND NOT x.withdrawn JOIN source p ON p.id=d.source_id AND p.trust IN ('A','B')
   JOIN score_revision w ON w.revision_id=x.id WHERE l.vulnerability_id=a.vulnerability_id),
 'history',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',h.id,'verdict',h.verdict,'reason',h.reason,'urgency',h.urgency,'score',h.score,'kev',h.kev,
   'createdAt',h.created_at,'supersededAt',h.superseded_at,'closedReason',h.closed_reason) ORDER BY h.id DESC),'[]')
   FROM assessment h WHERE h.component_id=a.component_id AND h.vulnerability_id=a.vulnerability_id),
 'reviews',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',w.id,'conclusion',w.conclusion,'rationale',w.rationale,'reviewedBy',w.reviewed_by,
   'reviewedAt',w.reviewed_at,'applies',w.basis=a.basis) ORDER BY w.id DESC),'[]')
   FROM assessment_review w WHERE w.vulnerability_id IN (SELECT a.vulnerability_id UNION ALL SELECT id FROM vulnerability WHERE merged_into=a.vulnerability_id) AND w.service_id=b.service_id AND w.identity=c.identity)),a.component_id`+
		assessmentTables+"JOIN visible_services($1) vs ON vs.id=b.service_id WHERE a.id=$2", c.AccountID, c.ID()).Scan(&item, &component)
	if err != nil {
		return nil, err
	}
	item["paths"], item["parents"] = []any{}, 0
	if component != nil {
		if item["paths"], item["parents"], err = inventory.Paths(c, c.Tx, *component); err != nil {
			return nil, err
		}
	}
	return item, nil
}

// reviewAssessment answers whether the advisory applies to one judgement.
func reviewAssessment(c *identity.Call) (any, error) {
	var in answer
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	return in.record(c, []int64{c.ID()})
}

// reviewAssessments gives the same answer to several judgements at once, such
// as all services with the same disputed vulnerability.
func reviewAssessments(c *identity.Call) (any, error) {
	var in struct {
		AssessmentIDs []int64
		answer
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	slices.Sort(in.AssessmentIDs)
	ids := slices.Compact(in.AssessmentIDs)
	if len(ids) == 0 || len(ids) > 100 {
		return nil, identity.Invalid
	}
	return in.record(c, ids)
}

type answer struct{ Conclusion, Rationale string }

// record covers every build of the service with the same component version. The
// answer lapses when the applicability changes.
func (in answer) record(c *identity.Call, ids []int64) (any, error) {
	in.Rationale = strings.TrimSpace(in.Rationale)
	if !slices.Contains([]string{confirmed, notAffected}, in.Conclusion) || in.Rationale == "" || utf8.RuneCountInString(in.Rationale) > 2000 ||
		strings.ContainsRune(in.Rationale, 0) {
		return nil, identity.Invalid
	}
	content, _ := json.Marshal([]any{ids, in})
	return c.Once("assessment.review", content, func() (int64, map[string]any, error) {
		var vulnerabilities []int64
		var found, judged int
		err := c.Row(`SELECT count(*),count(a.vulnerability_id),coalesce(array_agg(DISTINCT a.vulnerability_id ORDER BY a.vulnerability_id) FILTER (WHERE a.vulnerability_id IS NOT NULL),'{}')
 FROM assessment a JOIN sbom_revision r ON r.id=a.revision_id JOIN build b ON b.id=r.build_id
 WHERE a.id=ANY($2) AND b.service_id IN (SELECT id FROM visible_services($1))`, c.AccountID, ids).Scan(&found, &judged, &vulnerabilities)
		if err != nil {
			return 0, nil, err
		}
		if found != len(ids) {
			return 0, nil, identity.Missing
		}
		if judged != len(ids) {
			return 0, nil, identity.Invalid
		}
		// Matching holds the vulnerability while it replaces a judgement.
		if _, err = c.Tx.Exec(c, "SELECT FROM vulnerability WHERE id=ANY($1) ORDER BY id FOR NO KEY UPDATE", vulnerabilities); err != nil {
			return 0, nil, err
		}
		rows, err := c.Tx.Query(c, `INSERT INTO assessment_review(assessment_id,service_id,identity,vulnerability_id,basis,conclusion,rationale,reviewed_by)
 SELECT a.id,b.service_id,c.identity,a.vulnerability_id,a.basis,$2,$3,$4 FROM assessment a JOIN build b ON b.revision_id=a.revision_id
 JOIN component_occurrence c ON c.id=a.component_id WHERE a.id=ANY($1) AND a.superseded_at IS NULL ORDER BY a.id RETURNING id`,
			ids, in.Conclusion, in.Rationale, c.AccountID)
		if err != nil {
			return 0, nil, err
		}
		reviews, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil {
			return 0, nil, err
		}
		if len(reviews) != len(ids) {
			return 0, nil, identity.Conflict
		}
		for _, id := range reviews {
			if err = c.Audit("assessment.review", fmt.Sprint(id), "success"); err != nil {
				return 0, nil, err
			}
		}
		job, err := platform.Enqueue(c, c.Tx, platform.NewJob{Kind: "match", Payload: task{Vulnerabilities: vulnerabilities}})
		return job, map[string]any{}, err
	})
}
