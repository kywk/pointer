// Package reachability coordinates stage-2 controlled code usage analysis,
// cross-build deduplication caching, agent callbacks, and human confirmation.
package reachability

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pointer/server/internal/alerts"
	"pointer/server/internal/identity"
	"pointer/server/internal/inventory"
	"pointer/server/internal/platform"
)

const patience = 30 * time.Second

// Service manages stage-2 controlled analysis settings, HTTP routes, and workers.
type Service struct {
	db   *pgxpool.Pool
	auth *identity.Server
	out  *platform.Outbound
	http *http.Client
}

func New(db *pgxpool.Pool, auth *identity.Server) (*Service, error) {
	out, err := platform.NewOutbound()
	if err != nil {
		return nil, err
	}
	return &Service{
		db:   db,
		auth: auth,
		out:  out,
		http: &http.Client{
			Transport: out.Transport(patience),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// UseRootCAs adds a custom certificate pool for outbound agent requests in tests.
func (s *Service) UseRootCAs(pool *x509.CertPool) {
	s.http.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool}
}

func (s *Service) Register(m *http.ServeMux) {
	s.auth.Route(m, "GET", "admin/code-analysis", "system", 0, s.settings)
	s.auth.Route(m, "PUT", "admin/code-analysis", "system", 32<<10, s.changeSettings)
	s.auth.Route(m, "POST", "assessments/{id}/code-usage/analyze", "member", 8<<10, s.analyze)
	s.auth.Route(m, "POST", "assessments/{id}/code-usage/confirm", "member", 16<<10, s.confirm)
	s.auth.Route(m, "POST", "internal/analysis-jobs/{id}/result", "agent", 2<<20, s.callback)
	s.auth.Route(m, "GET", "services/{id}/vex", "member", 0, s.exportVEX)
}

var segment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func (s *Service) settings(c *identity.Call) (any, error) {
	var out json.RawMessage
	err := c.Row(`SELECT jsonb_build_object(
 'version',version,'mode',mode,'endpoint',endpoint,'project',project,'agent',agent,
 'credentialId',credential_id,'callbackCredentialId',callback_credential_id,'timeoutSeconds',timeout_seconds)
 FROM reachability_setting`).Scan(&out)
	return out, err
}

func (s *Service) changeSettings(c *identity.Call) (any, error) {
	var in struct {
		Version              int64  `json:"version"`
		Mode                 string `json:"mode"`
		Endpoint             string `json:"endpoint"`
		Project              string `json:"project"`
		Agent                string `json:"agent"`
		CredentialID         *int64 `json:"credentialId"`
		CallbackCredentialID *int64 `json:"callbackCredentialId"`
		TimeoutSeconds       *int   `json:"timeoutSeconds"`
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	timeout := 900
	if in.TimeoutSeconds != nil {
		timeout = *in.TimeoutSeconds
	}
	if timeout < 30 || timeout > 7200 {
		return nil, identity.Invalid
	}
	switch in.Mode {
	case "off":
		in.Endpoint, in.Project, in.Agent, in.CredentialID, in.CallbackCredentialID = "", "", "", nil, nil
	case "webhook":
		in.Project, in.Agent = "", ""
		if in.CallbackCredentialID == nil {
			return nil, identity.Invalid
		}
	case "corgi":
		if !segment.MatchString(in.Project) || !segment.MatchString(in.Agent) || in.CredentialID == nil || in.CallbackCredentialID == nil {
			return nil, identity.Invalid
		}
	default:
		return nil, identity.Invalid
	}
	if in.Mode != "off" {
		in.Endpoint = strings.TrimRight(strings.TrimSpace(in.Endpoint), "/")
		if !s.approved(in.Endpoint) {
			return nil, identity.Problem{Status: 422, Code: "endpoint", Message: "請輸入 HTTPS 位址。內網位址需先由部署設定 SOURCE_INTERNAL_HOSTS 核准。"}
		}
		var usable bool
		err := c.Row(`SELECT ($1::bigint IS NULL OR EXISTS(SELECT FROM integration_credential WHERE id=$1 AND kind='agent' AND revoked_at IS NULL))
 AND EXISTS(SELECT FROM integration_credential WHERE id=$2 AND kind='agent' AND revoked_at IS NULL)`,
			in.CredentialID, in.CallbackCredentialID).Scan(&usable)
		if err != nil {
			return nil, err
		}
		if !usable {
			return nil, identity.Invalid
		}
	}
	tag, err := c.Tx.Exec(c, `UPDATE reachability_setting
 SET version=version+1,mode=$2,endpoint=$3,project=$4,agent=$5,credential_id=$6,callback_credential_id=$7,timeout_seconds=$8,changed_at=now()
 WHERE version=$1`,
		in.Version, in.Mode, in.Endpoint, in.Project, in.Agent, in.CredentialID, in.CallbackCredentialID, timeout)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, identity.Conflict
	}
	return c.Changed("reachability.settings", 1)
}

func (s *Service) approved(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || len(raw) > 500 {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err != nil || platform.Public(ip) || s.out.Internal(u.Hostname())
}

func loadCodeUsage(ctx context.Context, tx pgx.Tx, cuID int64) (json.RawMessage, error) {
	var data json.RawMessage
	err := tx.QueryRow(ctx, "SELECT "+alerts.CodeUsageSelectSQL("cu", "b")+
		" FROM code_usage_assessment cu JOIN build b ON b.id=cu.build_id WHERE cu.id=$1", cuID).Scan(&data)
	return data, err
}

func (s *Service) analyze(c *identity.Call) (any, error) {
	var in struct {
		Force bool `json:"force"`
	}
	dec := json.NewDecoder(c.Req.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil && !errors.Is(err, io.EOF) {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			return nil, err
		}
		return nil, identity.Invalid
	} else if err == nil {
		if err := dec.Decode(new(any)); err != io.EOF {
			var large *http.MaxBytesError
			if errors.As(err, &large) {
				return nil, err
			}
			return nil, identity.Invalid
		}
	}

	var serviceID int64
	var canWork bool
	err := c.Row(`SELECT s.id,s.can_work
 FROM assessment a
 JOIN sbom_revision r ON r.id=a.revision_id
 JOIN build b ON b.id=r.build_id
 JOIN visible_services($1) s ON s.id=b.service_id
 WHERE a.id=$2`, c.AccountID, c.ID()).Scan(&serviceID, &canWork)
	if err != nil {
		return nil, err
	}
	if !canWork {
		return nil, identity.Forbidden
	}

	// Global lock order: service -> code_usage_assessment -> analysis_job.
	if _, err := c.Tx.Exec(c, "SELECT FROM service WHERE id=$1 AND disabled_at IS NULL FOR NO KEY UPDATE", serviceID); err != nil {
		return nil, err
	}
	if err := c.ActiveService(serviceID); err != nil {
		return nil, err
	}

	var a struct {
		buildID, vulnID int64
		componentID     *int64
		supersededAt    *time.Time
		verdict         string
		pkgKey, prodKey string
		purl, identity  string
		version         string
		repoURL         string
		commitSHA       string
	}
	err = c.Row(`SELECT b.id,coalesce(v.merged_into,a.vulnerability_id),a.component_id,a.superseded_at,a.verdict,
 coalesce(c.package_key,''),coalesce(c.product_key,''),coalesce(c.purl,''),coalesce(c.identity,''),coalesce(c.version,''),
 coalesce(b.repo_url,''),coalesce(b.commit_sha,'')
 FROM assessment a
 JOIN sbom_revision r ON r.id=a.revision_id
 JOIN build b ON b.id=r.build_id
 LEFT JOIN component_occurrence c ON c.id=a.component_id
 LEFT JOIN vulnerability v ON v.id=a.vulnerability_id
 WHERE a.id=$1`, c.ID()).Scan(&a.buildID, &a.vulnID, &a.componentID, &a.supersededAt, &a.verdict,
		&a.pkgKey, &a.prodKey, &a.purl, &a.identity, &a.version, &a.repoURL, &a.commitSHA)
	if err != nil {
		return nil, err
	}
	if a.supersededAt != nil || a.verdict != "confirmed" || a.componentID == nil || a.vulnID == 0 {
		return nil, identity.Problem{Status: 409, Code: "wrong_state", Message: "只有目前有效的確認命中判定可進行程式碼使用分析。"}
	}

	var existingID int64
	var existingVerdict string
	err = c.Row("SELECT id,verdict FROM code_usage_assessment WHERE assessment_id=$1 AND superseded_at IS NULL FOR UPDATE", c.ID()).
		Scan(&existingID, &existingVerdict)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	hasExisting := err == nil

	var activeJobID int64
	var activeJobStatus string
	var activeJobTimeout *time.Time
	hasActiveJob := false
	if hasExisting {
		err = c.Row(`SELECT id,status,timeout_at FROM analysis_job
 WHERE code_usage_id=$1 AND status IN ('queued','dispatched','running')
 ORDER BY id DESC LIMIT 1 FOR UPDATE`, existingID).Scan(&activeJobID, &activeJobStatus, &activeJobTimeout)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		if err == nil {
			hasActiveJob = true
		}
	}

	if hasExisting && existingVerdict == "pending" && hasActiveJob &&
		(activeJobTimeout == nil || activeJobTimeout.After(time.Now())) {
		if !in.Force {
			cu, err := loadCodeUsage(c, c.Tx, existingID)
			if err != nil {
				return nil, err
			}
			c.Status = http.StatusAccepted
			return map[string]any{"analysisJobId": activeJobID, "codeUsage": cu}, nil
		}
	}

	sf, err := resolveSurface(c, c.Tx, a.vulnID, a.pkgKey, a.prodKey)
	if err != nil {
		return nil, err
	}

	cancelAndSupersede := func() error {
		if !hasExisting {
			return nil
		}
		if _, err := c.Tx.Exec(c, `UPDATE analysis_job SET status='cancelled',finished_at=now(),last_error='forced_reanalysis'
 WHERE code_usage_id=$1 AND status IN ('queued','dispatched','running')`, existingID); err != nil {
			return err
		}
		_, err := c.Tx.Exec(c, "UPDATE code_usage_assessment SET superseded_at=now(),updated_at=now() WHERE id=$1", existingID)
		return err
	}

	if a.repoURL == "" || a.commitSHA == "" {
		if err := cancelAndSupersede(); err != nil {
			return nil, err
		}
		var cuID int64
		if err := c.Row(`INSERT INTO code_usage_assessment
 (assessment_id,build_id,vulnerability_id,package_key,purl,surface_id,surface_revision,verdict,failure_reason,trigger_kind,triggered_by)
 VALUES($1,$2,$3,$4,$5,$6,$7,'undetermined','missing_coordinates','manual',$8) RETURNING id`,
			c.ID(), a.buildID, a.vulnID, sf.PackageKey, a.purl, sf.ID, sf.Revision, c.AccountID).Scan(&cuID); err != nil {
			return nil, err
		}
		if err := c.Audit("code_usage.analyze", fmt.Sprint(cuID), "undetermined:missing_coordinates"); err != nil {
			return nil, err
		}
		cu, err := loadCodeUsage(c, c.Tx, cuID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"analysisJobId": nil, "codeUsage": cu}, nil
	}

	coord := packageCoord(a.purl, a.pkgKey, a.prodKey, a.identity, a.version)
	cacheKey, err := computeCacheKey(c, c.Tx, serviceID, a.vulnID, *a.componentID, coord, sf.Revision, a.repoURL, a.commitSHA)
	if err != nil {
		return nil, err
	}

	if !in.Force {
		hit, err := lookupCache(c, c.Tx, cacheKey)
		if err != nil {
			return nil, err
		}
		if hit != nil {
			if err := cancelAndSupersede(); err != nil {
				return nil, err
			}
			ev := hit.EvidenceChain
			if len(ev) == 0 {
				ev = json.RawMessage("[]")
			}
			var cuID int64
			if err := c.Row(`INSERT INTO code_usage_assessment
 (assessment_id,build_id,vulnerability_id,package_key,purl,surface_id,surface_revision,verdict,confidence,evidence_chain,search_scope,cache_key,source_hash,cached_from_id,trigger_kind,triggered_by)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'manual',$15) RETURNING id`,
				c.ID(), a.buildID, a.vulnID, sf.PackageKey, a.purl, hit.SurfaceID, hit.SurfaceRevision,
				hit.Verdict, hit.Confidence, ev, hit.SearchScope, cacheKey, hit.SourceHash, hit.ID, c.AccountID).Scan(&cuID); err != nil {
				return nil, err
			}
			if err := c.Audit("code_usage.analyze", fmt.Sprint(cuID), "cached:"+hit.Verdict); err != nil {
				return nil, err
			}
			cu, err := loadCodeUsage(c, c.Tx, cuID)
			if err != nil {
				return nil, err
			}
			return map[string]any{"analysisJobId": nil, "codeUsage": cu}, nil
		}
	}

	var mode string
	if err := c.Row("SELECT mode FROM reachability_setting").Scan(&mode); err != nil {
		return nil, err
	}
	if mode == "off" {
		return nil, identity.Problem{Status: 409, Code: "agent_off", Message: "請先設定並啟用受控分析代理。"}
	}

	if err := cancelAndSupersede(); err != nil {
		return nil, err
	}
	var cuID int64
	if err := c.Row(`INSERT INTO code_usage_assessment
 (assessment_id,build_id,vulnerability_id,package_key,purl,surface_id,surface_revision,verdict,trigger_kind,triggered_by)
 VALUES($1,$2,$3,$4,$5,$6,$7,'pending','manual',$8) RETURNING id`,
		c.ID(), a.buildID, a.vulnID, sf.PackageKey, a.purl, sf.ID, sf.Revision, c.AccountID).Scan(&cuID); err != nil {
		return nil, err
	}
	var jobID int64
	if err := c.Row("INSERT INTO analysis_job(code_usage_id,status) VALUES($1,'queued') RETURNING id", cuID).Scan(&jobID); err != nil {
		return nil, err
	}
	if err := c.Audit("code_usage.analyze", fmt.Sprint(cuID), "queued"); err != nil {
		return nil, err
	}
	cu, err := loadCodeUsage(c, c.Tx, cuID)
	if err != nil {
		return nil, err
	}
	c.Status = http.StatusAccepted
	return map[string]any{"analysisJobId": jobID, "codeUsage": cu}, nil
}

type callSiteInput struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Column  *int   `json:"column,omitempty"`
	Symbol  string `json:"symbol,omitempty"`
	Snippet string `json:"snippet,omitempty"`
	Kind    string `json:"kind,omitempty"`
}

type evidenceChainItem struct {
	DependencyPath any             `json:"dependencyPath"`
	CallSites      []callSiteInput `json:"callSites"`
}

var allowedCallSiteKinds = []string{"direct_call", "indirect_call", "reflection", "config", "import", "other"}

func (s *Service) callback(c *identity.Call) (any, error) {
	rawBody, err := io.ReadAll(c.Req.Body)
	if err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			return nil, err
		}
		return nil, identity.Invalid
	}
	if denied, err := c.AuthorizeAgent(rawBody); err != nil || denied != nil {
		return denied, err
	}

	var cuID int64
	err = c.Row("SELECT code_usage_id FROM analysis_job WHERE id=$1", c.ID()).Scan(&cuID)
	if err != nil {
		return nil, err
	}

	// Global lock order: code_usage_assessment BEFORE analysis_job.
	var cu struct {
		assessmentID, buildID, vulnID int64
		serviceID                     int64
		componentID                   *int64
		surfaceRev                    int
		pkgKey, prodKey               string
		purl, identity, version       string
		repoURL, commitSHA            string
		supersededAt                  *time.Time
	}
	err = c.Row(`SELECT cu.assessment_id,cu.build_id,cu.vulnerability_id,b.service_id,a.component_id,cu.surface_revision,
 coalesce(c.package_key,''),coalesce(c.product_key,''),coalesce(c.purl,''),coalesce(c.identity,''),coalesce(c.version,''),
 coalesce(b.repo_url,''),coalesce(b.commit_sha,''),cu.superseded_at
 FROM code_usage_assessment cu
 JOIN assessment a ON a.id=cu.assessment_id
 JOIN build b ON b.id=cu.build_id
 LEFT JOIN component_occurrence c ON c.id=a.component_id
 WHERE cu.id=$1 FOR UPDATE OF cu`, cuID).
		Scan(&cu.assessmentID, &cu.buildID, &cu.vulnID, &cu.serviceID, &cu.componentID, &cu.surfaceRev,
			&cu.pkgKey, &cu.prodKey, &cu.purl, &cu.identity, &cu.version, &cu.repoURL, &cu.commitSHA, &cu.supersededAt)
	if err != nil {
		return nil, err
	}

	var status string
	var callbackDigest []byte
	err = c.Row("SELECT status,callback_digest FROM analysis_job WHERE id=$1 FOR UPDATE", c.ID()).
		Scan(&status, &callbackDigest)
	if err != nil {
		return nil, err
	}

	digest := sha256.Sum256(rawBody)
	if status == "succeeded" && bytes.Equal(callbackDigest, digest[:]) {
		return map[string]int64{"id": c.ID()}, nil
	}
	if status != "dispatched" && status != "running" {
		return nil, identity.Conflict
	}
	if cu.supersededAt != nil {
		return nil, identity.Conflict
	}

	var in struct {
		Verdict        string          `json:"verdict"`
		Confidence     *float64        `json:"confidence"`
		CallSites      []callSiteInput `json:"callSites"`
		SearchScope    string          `json:"searchScope"`
		FailureReason  string          `json:"failureReason"`
		SourceHash     string          `json:"sourceHash"`
		ExternalTaskID string          `json:"externalTaskId"`
	}
	dec := json.NewDecoder(bytes.NewReader(rawBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, identity.Invalid
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, identity.Invalid
	}

	if !slices.Contains([]string{"used", "possibly_used", "not_used", "undetermined"}, in.Verdict) {
		return nil, identity.Invalid
	}
	var conf *float64
	if in.Confidence != nil {
		if math.IsNaN(*in.Confidence) || math.IsInf(*in.Confidence, 0) || *in.Confidence < 0 || *in.Confidence > 1 {
			return nil, identity.Invalid
		}
		v := math.Round(*in.Confidence*100) / 100
		conf = &v
	}
	if len(in.CallSites) > 50 || (in.Verdict == "used" && len(in.CallSites) == 0) {
		return nil, identity.Invalid
	}
	cleanSites := make([]callSiteInput, 0, len(in.CallSites))
	for _, site := range in.CallSites {
		if utf8.RuneCountInString(site.File) > 500 || utf8.RuneCountInString(site.Symbol) > 200 || utf8.RuneCountInString(site.Snippet) > 1000 {
			return nil, identity.Invalid
		}
		file := plainLine(site.File, 500)
		if file == "" || site.Line < 1 || (site.Column != nil && *site.Column < 1) {
			return nil, identity.Invalid
		}
		if site.Kind != "" && !slices.Contains(allowedCallSiteKinds, site.Kind) {
			return nil, identity.Invalid
		}
		cleanSites = append(cleanSites, callSiteInput{
			File:    file,
			Line:    site.Line,
			Column:  site.Column,
			Symbol:  plainLine(site.Symbol, 200),
			Snippet: plainText(site.Snippet, 1000),
			Kind:    site.Kind,
		})
	}
	if utf8.RuneCountInString(in.SearchScope) > 2000 || utf8.RuneCountInString(in.FailureReason) > 160 ||
		len(in.SourceHash) > 128 || strings.ContainsAny(in.SourceHash, " \r\n\t\x00") ||
		utf8.RuneCountInString(in.ExternalTaskID) > 160 {
		return nil, identity.Invalid
	}
	searchScope := plainText(in.SearchScope, 2000)
	failureReason := plainLine(in.FailureReason, 160)
	if in.Verdict == "undetermined" && failureReason == "" {
		failureReason = "agent_failed"
	}
	sourceHash := strings.TrimSpace(in.SourceHash)
	externalTaskID := plainLine(in.ExternalTaskID, 160)

	chain := []evidenceChainItem{}
	if len(cleanSites) > 0 {
		if cu.componentID != nil {
			paths, _, err := inventory.Paths(c, c.Tx, *cu.componentID)
			if err != nil {
				return nil, err
			}
			for _, p := range paths {
				chain = append(chain, evidenceChainItem{DependencyPath: p, CallSites: cleanSites})
			}
		}
		if len(chain) == 0 {
			chain = append(chain, evidenceChainItem{DependencyPath: []any{}, CallSites: cleanSites})
		}
	}
	chainJSON, err := json.Marshal(chain)
	if err != nil {
		return nil, err
	}

	var cacheKey []byte
	if slices.Contains([]string{"used", "possibly_used", "not_used"}, in.Verdict) &&
		cu.componentID != nil && cu.repoURL != "" && cu.commitSHA != "" {
		coord := packageCoord(cu.purl, cu.pkgKey, cu.prodKey, cu.identity, cu.version)
		cacheKey, err = computeCacheKey(c, c.Tx, cu.serviceID, cu.vulnID, *cu.componentID, coord, cu.surfaceRev, cu.repoURL, cu.commitSHA)
		if err != nil {
			return nil, err
		}
	}

	jobStatus := "succeeded"
	var lastErr *string
	if in.Verdict == "undetermined" {
		jobStatus = "failed"
		lastErr = &failureReason
	}
	tag, err := c.Tx.Exec(c, `UPDATE analysis_job
 SET status=$2,callback_digest=$3,external_task_id=coalesce(nullif($4,''),external_task_id),last_error=$5,finished_at=now()
 WHERE id=$1 AND status IN ('dispatched','running')`, c.ID(), jobStatus, digest[:], externalTaskID, lastErr)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, identity.Conflict
	}

	if _, err := c.Tx.Exec(c, `UPDATE code_usage_assessment
 SET verdict=$2,confidence=$3,evidence_chain=$4,search_scope=$5,failure_reason=$6,cache_key=$7,source_hash=$8,updated_at=now()
 WHERE id=$1`, cuID, in.Verdict, conf, chainJSON, searchScope, failureReason, cacheKey, sourceHash); err != nil {
		return nil, err
	}
	if err := c.Audit("agent.callback.result", fmt.Sprint(c.ID()), in.Verdict); err != nil {
		return nil, err
	}
	return map[string]int64{"id": c.ID()}, nil
}

func plainLine(s string, maxRunes int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar:
			return -1
		}
		return r
	}, s)
	return truncateRunes(strings.TrimSpace(s), maxRunes)
}

func plainText(s string, maxRunes int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n':
			return r
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar:
			return -1
		}
		return r
	}, s)
	return truncateRunes(strings.TrimSpace(s), maxRunes)
}

func truncateRunes(s string, maxRunes int) string {
	if r := []rune(s); len(r) > maxRunes {
		return strings.TrimSpace(string(r[:maxRunes]))
	}
	return s
}
