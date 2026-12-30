package reachability

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"pointer/server/internal/identity"
)

const pointerToolVersion = "2.0.0"

type openVexDocument struct {
	Context    string             `json:"@context"`
	ID         string             `json:"@id"`
	Author     string             `json:"author"`
	Role       string             `json:"role"`
	Timestamp  string             `json:"timestamp"`
	Version    int                `json:"version"`
	Tooling    string             `json:"tooling"`
	Statements []openVexStatement `json:"statements"`
}

type openVexVulnerability struct {
	ID          string `json:"@id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

type openVexIdentifiers struct {
	PURL string `json:"purl"`
}

type openVexSubcomponent struct {
	ID          string              `json:"@id"`
	Identifiers *openVexIdentifiers `json:"identifiers,omitempty"`
}

type openVexProduct struct {
	ID            string                `json:"@id"`
	Identifiers   *openVexIdentifiers   `json:"identifiers"`
	Subcomponents []openVexSubcomponent `json:"subcomponents"`
}

type openVexStatement struct {
	Vulnerability            openVexVulnerability `json:"vulnerability"`
	Products                 []openVexProduct     `json:"products"`
	Status                   string               `json:"status"`
	Justification            string               `json:"justification,omitempty"`
	ImpactStatement          string               `json:"impact_statement,omitempty"`
	ActionStatement          string               `json:"action_statement,omitempty"`
	ActionStatementTimestamp string               `json:"action_statement_timestamp,omitempty"`
	Timestamp                string               `json:"timestamp"`
}

type cdxDocument struct {
	BOMFormat       string             `json:"bomFormat"`
	SpecVersion     string             `json:"specVersion"`
	SerialNumber    string             `json:"serialNumber"`
	Version         int                `json:"version"`
	Metadata        cdxMetadata        `json:"metadata"`
	Vulnerabilities []cdxVulnerability `json:"vulnerabilities"`
}

type cdxMetadata struct {
	Timestamp string           `json:"timestamp"`
	Tools     cdxTools         `json:"tools"`
	Component cdxMetaComponent `json:"component"`
}

type cdxTools struct {
	Components []cdxToolComponent `json:"components"`
}

type cdxToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type cdxMetaComponent struct {
	Type   string `json:"type"`
	BOMRef string `json:"bom-ref"`
	Group  string `json:"group,omitempty"`
	Name   string `json:"name"`
}

type cdxRating struct {
	Score    float64 `json:"score"`
	Severity string  `json:"severity"`
	Method   string  `json:"method"`
}

type cdxAnalysis struct {
	State         string   `json:"state"`
	Justification string   `json:"justification,omitempty"`
	Response      []string `json:"response,omitempty"`
	Detail        string   `json:"detail"`
}

type cdxAffectedVersion struct {
	Version string `json:"version"`
	Status  string `json:"status"`
}

type cdxAffects struct {
	Ref      string               `json:"ref"`
	Versions []cdxAffectedVersion `json:"versions,omitempty"`
}

type cdxVulnerability struct {
	ID          string       `json:"id"`
	Description string       `json:"description,omitempty"`
	Ratings     []cdxRating  `json:"ratings,omitempty"`
	Analysis    cdxAnalysis  `json:"analysis"`
	Affects     []cdxAffects `json:"affects"`
}

type vexRow struct {
	AssessmentID       int64
	Verdict            string
	Reason             string
	Score              *float64
	KEV                bool
	BuildID            int64
	BuildName          string
	BuildVersion       string
	VulnKey            string
	VulnDescription    string
	CVSSVersion        string
	ComponentID        int64
	ComponentName      string
	ComponentVersion   string
	ComponentPURL      string
	ComponentIdentity  string
	CUVerdict          string
	CUFailureReason    string
	CUReviewConclusion string
	CUReviewAction     string
	CUReviewerName     string
	CUReviewedAt       *time.Time
	CUReviewNote       string
	S1ReviewerName     string
	S1ReviewedAt       *time.Time
	S1Rationale        string
}

type vexDecision struct {
	openVexStatus        string
	openVexJustification string
	cdxState             string
	cdxJustification     string
	cdxAffectedStatus    string
	detail               string
}

func (s *Service) exportVEX(c *identity.Call) (any, error) {
	serviceID := c.ID()
	q := c.Req.URL.Query()

	format := "openvex"
	if q.Has("format") {
		format = q.Get("format")
		if format != "openvex" && format != "cyclonedx" {
			return nil, identity.Invalid
		}
	}

	var buildID *int64
	if q.Has("buildId") {
		bid, err := strconv.ParseInt(q.Get("buildId"), 10, 64)
		if err != nil || bid <= 0 {
			return nil, identity.Invalid
		}
		buildID = &bid
	}

	var svcName, projName string
	err := c.Row(`SELECT s.name, p.name
 FROM visible_services($1) s
 JOIN project p ON p.id=s.project_id
 WHERE s.id=$2`, c.AccountID, serviceID).Scan(&svcName, &projName)
	if err != nil {
		return nil, err
	}

	if buildID != nil {
		var exists int64
		err = c.Row("SELECT id FROM build WHERE id=$1 AND service_id=$2", *buildID, serviceID).Scan(&exists)
		if err != nil {
			return nil, err
		}
	}

	items, err := vexRows(c, serviceID, buildID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	var doc any
	name := "openvex"
	if format == "cyclonedx" {
		name = "cyclonedx-vex"
		doc, err = cycloneDX(serviceID, svcName, projName, now, items)
		if err != nil {
			return nil, err
		}
	} else {
		doc = openVEX(s.auth.Origin(), serviceID, buildID, now, items)
	}
	body, err := marshalCleanJSON(doc)
	if err != nil {
		return nil, err
	}
	return identity.Attachment{
		ContentType: "application/json; charset=utf-8",
		Filename:    fmt.Sprintf("pointer-service-%d-%s.json", serviceID, name),
		Body:        body,
	}, nil
}

// vexRows reads the current judgements of one build, or of every build that is
// deployed and the newest one.
func vexRows(c *identity.Call, serviceID int64, buildID *int64) ([]vexRow, error) {
	rows, err := c.Tx.Query(c, `WITH ready_builds AS (
  SELECT b.id, b.name, b.version, b.revision_id, b.retired_at, b.historical,
         r.created_at AS rev_created_at, r.id AS rev_id
  FROM build b
  JOIN sbom_revision r ON r.id = b.revision_id
  WHERE b.service_id = $1 AND b.revision_id IS NOT NULL AND r.ready_at IS NOT NULL
),
scoped_builds AS (
  SELECT id, name, version, revision_id
  FROM ready_builds
  WHERE CASE
    WHEN $2::bigint IS NOT NULL THEN id = $2
    ELSE EXISTS (
      SELECT FROM environment e
      JOIN deployed_version d ON d.environment_id = e.id
      WHERE e.service_id = $1 AND d.build_name = ready_builds.name
    ) OR id IN (
      SELECT id FROM ready_builds
      WHERE retired_at IS NULL AND NOT historical
      ORDER BY rev_created_at DESC, rev_id DESC
      LIMIT 1
    )
  END
)
SELECT
  a.id,
  a.verdict,
  a.reason,
  a.score::float8,
  a.kev,
  b.id,
  b.name,
  b.version,
  v.key,
  coalesce(
    nullif((
      SELECT dr.body
      FROM document_vulnerability l
      JOIN document d ON d.id = l.document_id
      JOIN document_revision dr ON dr.id = d.revision_id
      JOIN source src ON src.id = d.source_id
      WHERE l.vulnerability_id = v.id AND d.kind = 'vulnerability' AND dr.body <> ''
      ORDER BY dr.withdrawn, src.trust = 'C', d.external_id <> v.key, d.id
      LIMIT 1
    ), ''),
    v.title,
    ''
  ),
  coalesce(
    (SELECT sr.cvss
     FROM jsonb_array_elements(a.evidence) e
     JOIN score_revision sr ON sr.id = (e->>'score')::bigint
     WHERE e->>'role' = 'score' AND (e->>'score') ~ '^[0-9]+$'
     ORDER BY sr.base DESC, sr.id DESC
     LIMIT 1),
    (SELECT sr.cvss
     FROM document_vulnerability l
     JOIN document d ON d.id = l.document_id
     JOIN document_revision dr ON dr.id = d.revision_id AND NOT dr.withdrawn
     JOIN source src ON src.id = d.source_id
     JOIN score_revision sr ON sr.revision_id = dr.id
     WHERE l.vulnerability_id = v.id
     ORDER BY (src.trust IN ('A','B')) DESC, (sr.base = a.score) DESC, (sr.cvss <> '2.0') DESC, sr.base DESC, sr.id DESC
     LIMIT 1),
    ''
  ),
  c.id,
  c.name,
  c.version,
  coalesce(c.purl, ''),
  c.identity,
  coalesce(cu.verdict, ''),
  coalesce(cu.failure_reason, ''),
  coalesce(cu.review_conclusion, ''),
  coalesce(cu.review_action, ''),
  coalesce(ra.name, ''),
  cu.reviewed_at,
  coalesce(cu.review_note, ''),
  coalesce(s1r.reviewer_name, ''),
  s1r.reviewed_at,
  coalesce(s1r.rationale, '')
FROM scoped_builds b
JOIN assessment a ON a.revision_id = b.revision_id
  AND a.superseded_at IS NULL
  AND a.vulnerability_id IS NOT NULL
  AND a.component_id IS NOT NULL
JOIN vulnerability va ON va.id = a.vulnerability_id
JOIN vulnerability v ON v.id = coalesce(va.merged_into, va.id)
JOIN component_occurrence c ON c.id = a.component_id
LEFT JOIN code_usage_assessment cu ON cu.assessment_id = a.id AND cu.superseded_at IS NULL
LEFT JOIN account ra ON ra.id = cu.reviewed_by
LEFT JOIN LATERAL (
  SELECT ar.reviewed_at, ar.rationale, acc.name AS reviewer_name
  FROM assessment_review ar
  JOIN account acc ON acc.id = ar.reviewed_by
  WHERE ar.id = coalesce(
    (SELECT (e->>'review')::bigint
     FROM jsonb_array_elements(a.evidence) e
     WHERE e->>'role' = 'review' AND (e->>'review') ~ '^[0-9]+$'
     LIMIT 1),
    (SELECT w.id
     FROM assessment_review w
     WHERE w.vulnerability_id IN (SELECT v.id UNION ALL SELECT id FROM vulnerability WHERE merged_into = v.id)
       AND w.service_id = $1 AND w.identity = c.identity AND w.basis = a.basis
     ORDER BY w.id DESC
     LIMIT 1)
  )
) s1r ON a.reason = 'reviewed'
ORDER BY v.key, b.id, a.id`, serviceID, buildID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []vexRow
	for rows.Next() {
		var r vexRow
		if err := rows.Scan(
			&r.AssessmentID,
			&r.Verdict,
			&r.Reason,
			&r.Score,
			&r.KEV,
			&r.BuildID,
			&r.BuildName,
			&r.BuildVersion,
			&r.VulnKey,
			&r.VulnDescription,
			&r.CVSSVersion,
			&r.ComponentID,
			&r.ComponentName,
			&r.ComponentVersion,
			&r.ComponentPURL,
			&r.ComponentIdentity,
			&r.CUVerdict,
			&r.CUFailureReason,
			&r.CUReviewConclusion,
			&r.CUReviewAction,
			&r.CUReviewerName,
			&r.CUReviewedAt,
			&r.CUReviewNote,
			&r.S1ReviewerName,
			&r.S1ReviewedAt,
			&r.S1Rationale,
		); err != nil {
			return nil, err
		}
		items = append(items, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func cycloneDX(serviceID int64, service, project, now string, items []vexRow) (cdxDocument, error) {
	uuid, err := newUUIDv4()
	if err != nil {
		return cdxDocument{}, err
	}
	doc := cdxDocument{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: "urn:uuid:" + uuid,
		Version:      1,
		Metadata: cdxMetadata{
			Timestamp: now,
			Tools: cdxTools{
				Components: []cdxToolComponent{
					{Type: "application", Name: "Pointer", Version: pointerToolVersion},
				},
			},
			Component: cdxMetaComponent{
				Type:   "application",
				BOMRef: fmt.Sprintf("service-%d", serviceID),
				Group:  plainLine(project, 160),
				Name:   plainLine(service, 160),
			},
		},
		Vulnerabilities: make([]cdxVulnerability, 0, len(items)),
	}
	for _, r := range items {
		dec := evaluateVEXDecision(r)
		compRef := r.ComponentPURL
		if compRef == "" {
			compRef = fmt.Sprintf("urn:pointer:service:%d:build:%d:component:%d", serviceID, r.BuildID, r.ComponentID)
		}
		aff := cdxAffects{Ref: compRef}
		if r.ComponentVersion != "" {
			aff.Versions = []cdxAffectedVersion{{
				Version: r.ComponentVersion,
				Status:  dec.cdxAffectedStatus,
			}}
		}
		analysis := cdxAnalysis{
			State:  dec.cdxState,
			Detail: dec.detail,
		}
		if dec.cdxState == "not_affected" {
			analysis.Justification = dec.cdxJustification
		} else if dec.cdxState == "exploitable" {
			analysis.Response = []string{"update"}
		}
		v := cdxVulnerability{
			ID:          r.VulnKey,
			Description: plainText(r.VulnDescription, 4000),
			Analysis:    analysis,
			Affects:     []cdxAffects{aff},
		}
		if r.Score != nil && *r.Score > 0 {
			v.Ratings = []cdxRating{{
				Score:    *r.Score,
				Severity: cdxSeverity(*r.Score),
				Method:   cdxCVSSMethod(r.CVSSVersion),
			}}
		}
		doc.Vulnerabilities = append(doc.Vulnerabilities, v)
	}
	return doc, nil
}

func openVEX(origin string, serviceID int64, buildID *int64, now string, items []vexRow) openVexDocument {
	docID := fmt.Sprintf("%s/api/v1/services/%d/vex?format=openvex", strings.TrimRight(origin, "/"), serviceID)
	if buildID != nil {
		docID += fmt.Sprintf("&buildId=%d", *buildID)
	}
	doc := openVexDocument{
		Context:    "https://openvex.dev/ns/v0.2.0",
		ID:         docID,
		Author:     "Pointer",
		Role:       "Document Creator",
		Timestamp:  now,
		Version:    1,
		Tooling:    "Pointer/" + pointerToolVersion,
		Statements: make([]openVexStatement, 0, len(items)),
	}
	for _, r := range items {
		dec := evaluateVEXDecision(r)
		productPURL := fmt.Sprintf("pkg:generic/service-%d", serviceID)
		if r.BuildVersion != "" {
			productPURL += "@" + url.PathEscape(r.BuildVersion)
		}
		subID := r.ComponentPURL
		var subIdent *openVexIdentifiers
		if subID != "" {
			subIdent = &openVexIdentifiers{PURL: r.ComponentPURL}
		} else {
			subID = "urn:pointer:component:" + url.PathEscape(r.ComponentIdentity)
		}
		stmt := openVexStatement{
			Vulnerability: openVexVulnerability{
				ID:          vulnIRI(r.VulnKey),
				Name:        r.VulnKey,
				Description: plainText(r.VulnDescription, 4000),
			},
			Products: []openVexProduct{
				{
					ID:          fmt.Sprintf("urn:pointer:service:%d:build:%d", serviceID, r.BuildID),
					Identifiers: &openVexIdentifiers{PURL: productPURL},
					Subcomponents: []openVexSubcomponent{
						{
							ID:          subID,
							Identifiers: subIdent,
						},
					},
				},
			},
			Status:    dec.openVexStatus,
			Timestamp: now,
		}
		switch dec.openVexStatus {
		case "not_affected":
			stmt.Justification = dec.openVexJustification
			stmt.ImpactStatement = dec.detail
		case "affected":
			stmt.ActionStatement = dec.detail
			stmt.ActionStatementTimestamp = now
		}
		doc.Statements = append(doc.Statements, stmt)
	}
	return doc
}

// evaluateVEXDecision applies the strict 5-tier safety precedence so unreviewed AI
// not_used, downgrade, undetermined, pending, suspected, or unlisted_version
// assessments can never emit not_affected.
func evaluateVEXDecision(r vexRow) vexDecision {
	buildLabel := r.BuildName
	if r.BuildVersion != "" {
		buildLabel = fmt.Sprintf("%s (%s)", r.BuildName, r.BuildVersion)
	}
	compLabel := r.ComponentName
	if r.ComponentVersion != "" {
		compLabel += " " + r.ComponentVersion
	}

	cuReviewer := plainLine(r.CUReviewerName, 160)
	cuNote := plainText(r.CUReviewNote, 1000)

	// 1. Human override to 'used' always takes highest precedence.
	if r.Verdict == "confirmed" && r.CUReviewConclusion == "used" {
		detail := fmt.Sprintf("Build %s component %s: human-confirmed stage-2 code usage (affected).", buildLabel, compLabel)
		if cuReviewer != "" && r.CUReviewedAt != nil {
			detail = fmt.Sprintf("Build %s component %s: human-confirmed stage-2 code usage by %s at %s", buildLabel, compLabel, cuReviewer, r.CUReviewedAt.UTC().Format(time.RFC3339))
			if cuNote != "" {
				detail += " — " + cuNote
			}
		}
		return vexDecision{
			openVexStatus:     "affected",
			cdxState:          "exploitable",
			cdxAffectedStatus: "affected",
			detail:            detail,
		}
	}

	// 2. Human-confirmed stage-2 not_used + exclude with complete reviewer attribution & note.
	if r.Verdict == "confirmed" &&
		r.CUReviewConclusion == "not_used" &&
		r.CUReviewAction == "exclude" &&
		cuReviewer != "" &&
		r.CUReviewedAt != nil &&
		cuNote != "" {
		detail := fmt.Sprintf("Build %s component %s: human-confirmed stage-2 code usage exclusion by %s at %s — %s",
			buildLabel, compLabel, cuReviewer, r.CUReviewedAt.UTC().Format(time.RFC3339), cuNote)
		return vexDecision{
			openVexStatus:        "not_affected",
			openVexJustification: "vulnerable_code_not_present",
			cdxState:             "not_affected",
			cdxJustification:     "code_not_reachable",
			cdxAffectedStatus:    "unaffected",
			detail:               detail,
		}
	}

	// 3. Stage-1 deterministic unaffected or Stage-1 human false-positive review.
	if r.Verdict == "not_affected" {
		s1Reviewer := plainLine(r.S1ReviewerName, 160)
		s1Rationale := plainText(r.S1Rationale, 1000)
		var detail string
		if r.Reason == "reviewed" && s1Reviewer != "" && r.S1ReviewedAt != nil {
			detail = fmt.Sprintf("Build %s component %s: stage-1 human applicability review (not_affected) by %s at %s",
				buildLabel, compLabel, s1Reviewer, r.S1ReviewedAt.UTC().Format(time.RFC3339))
			if s1Rationale != "" {
				detail += " — " + s1Rationale
			}
		} else {
			detail = fmt.Sprintf("Build %s component %s: stage-1 deterministic assessment determined not_affected (reason: %s).",
				buildLabel, compLabel, r.Reason)
		}
		return vexDecision{
			openVexStatus:        "not_affected",
			openVexJustification: "vulnerable_code_not_present",
			cdxState:             "not_affected",
			cdxJustification:     "code_not_present",
			cdxAffectedStatus:    "unaffected",
			detail:               detail,
		}
	}

	// 4. All remaining stage-1 confirmed assessments stay affected/exploitable.
	if r.Verdict == "confirmed" {
		var detail string
		switch {
		case r.CUReviewConclusion == "not_used" && r.CUReviewAction == "downgrade":
			detail = fmt.Sprintf("Build %s component %s: stage-2 not_used confirmed with downgrade watch (alert remains active, not excluded)", buildLabel, compLabel)
			if cuReviewer != "" && r.CUReviewedAt != nil {
				detail += fmt.Sprintf(" by %s at %s", cuReviewer, r.CUReviewedAt.UTC().Format(time.RFC3339))
			}
			if cuNote != "" {
				detail += " — " + cuNote
			}
		case r.CUVerdict == "not_used":
			detail = fmt.Sprintf("Build %s component %s: AI stage-2 assessment reported not_used and is awaiting human confirmation; treated as affected.", buildLabel, compLabel)
		case r.CUVerdict == "used":
			detail = fmt.Sprintf("Build %s component %s: stage-2 code usage analysis confirmed vulnerable code is used.", buildLabel, compLabel)
		case r.CUVerdict == "possibly_used":
			detail = fmt.Sprintf("Build %s component %s: stage-2 code usage analysis reported possibly_used.", buildLabel, compLabel)
		case r.CUVerdict == "pending":
			detail = fmt.Sprintf("Build %s component %s: stage-2 code usage analysis is pending.", buildLabel, compLabel)
		case r.CUVerdict == "undetermined":
			reason := plainLine(r.CUFailureReason, 160)
			if reason != "" {
				detail = fmt.Sprintf("Build %s component %s: stage-2 code usage analysis undetermined (%s); treated as affected.", buildLabel, compLabel, reason)
			} else {
				detail = fmt.Sprintf("Build %s component %s: stage-2 code usage analysis undetermined; treated as affected.", buildLabel, compLabel)
			}
		default:
			detail = fmt.Sprintf("Build %s component %s: stage-1 confirmed match (%s); stage-2 code usage not excluded.", buildLabel, compLabel, r.Reason)
		}
		return vexDecision{
			openVexStatus:     "affected",
			cdxState:          "exploitable",
			cdxAffectedStatus: "affected",
			detail:            detail,
		}
	}

	// 5. suspected / undetermined (including unlisted_version) -> under_investigation / in_triage.
	detail := fmt.Sprintf("Build %s component %s: stage-1 verdict %s (reason: %s); under investigation.", buildLabel, compLabel, r.Verdict, r.Reason)
	return vexDecision{
		openVexStatus:     "under_investigation",
		cdxState:          "in_triage",
		cdxAffectedStatus: "unknown",
		detail:            detail,
	}
}

func vulnIRI(key string) string {
	switch {
	case strings.HasPrefix(key, "CVE-"):
		return "https://www.cve.org/CVERecord?id=" + url.QueryEscape(key)
	case strings.HasPrefix(key, "GHSA-"):
		return "https://github.com/advisories/" + url.PathEscape(key)
	default:
		return "https://osv.dev/vulnerability/" + url.PathEscape(key)
	}
}

func cdxSeverity(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	default:
		return "low"
	}
}

func cdxCVSSMethod(cvss string) string {
	switch strings.TrimSpace(cvss) {
	case "2.0":
		return "CVSSv2"
	case "3.0":
		return "CVSSv3"
	case "3.1":
		return "CVSSv31"
	case "4.0":
		return "CVSSv4"
	default:
		return "other"
	}
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func marshalCleanJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
