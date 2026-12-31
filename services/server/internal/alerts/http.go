package alerts

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/identity"
	"pointer/server/internal/intelligence"
)

// Register adds the alert endpoints. Lists, totals and details cover only the
// services that the caller may see.
func Register(m *http.ServeMux, auth *identity.Server) {
	auth.Route(m, "GET", "alerts", "member", 0, list)
	auth.Route(m, "GET", "alerts/{id}", "member", 0, detail)
	auth.Route(m, "GET", "alerts/{id}/remediations", "member", 0, remediations)
	auth.Route(m, "GET", "alerts/{id}/activities", "member", 0, activities)
	auth.Route(m, "GET", "alerts/{id}/assignees", "member", 0, assignees)
	auth.Route(m, "POST", "alerts/{id}/actions", "member", 16<<10, act)
	auth.Route(m, "POST", "alerts/{id}/risk-requests", "member", 16<<10, requestRisk)
	auth.Route(m, "POST", "risk-requests/{id}/decisions", "security", 16<<10, decideRisk)
}

// SourceCoordinatesSQL projects build source coordinates as SourceCoordinates or NULL.
func SourceCoordinatesSQL(b string) string {
	return fmt.Sprintf(`CASE WHEN %[1]s.repo_url IS NOT NULL OR %[1]s.commit_sha IS NOT NULL OR %[1]s.branch IS NOT NULL OR %[1]s.source_provider IS NOT NULL
 THEN jsonb_build_object('repoUrl',%[1]s.repo_url,'commitSha',%[1]s.commit_sha,'branch',%[1]s.branch,'sourceProvider',%[1]s.source_provider) END`, b)
}

// CodeUsageSelectSQL projects a code_usage_assessment row (with surface and source)
// as CodeUsageAssessment or NULL.
func CodeUsageSelectSQL(cu, b string) string {
	return fmt.Sprintf(`CASE WHEN %[1]s.id IS NOT NULL THEN jsonb_build_object(
 'id',%[1]s.id,
 'assessmentId',%[1]s.assessment_id,
 'verdict',%[1]s.verdict,
 'confidence',%[1]s.confidence::float8,
 'surfaceRevision',%[1]s.surface_revision,
 'surface',(SELECT jsonb_build_object(
   'id',sf.id,'packageKey',sf.package_key,'revision',sf.revision,'status',sf.status,'summary',sf.summary,
   'affectedModules',sf.affected_modules,'affectedSymbols',sf.affected_symbols,'requiredConditions',sf.required_conditions,
   'citations',sf.citations,'provider',sf.provider,'generator',sf.generator,'confidence',sf.confidence::float8,'generatedAt',sf.generated_at)
  FROM vulnerable_surface sf WHERE sf.id=%[1]s.surface_id),
 'source',`+SourceCoordinatesSQL(b)+`,
 'evidenceChain',%[1]s.evidence_chain,
 'searchScope',%[1]s.search_scope,
 'failureReason',%[1]s.failure_reason,
 'sourceHash',%[1]s.source_hash,
 'cachedFromId',%[1]s.cached_from_id,
 'triggerKind',%[1]s.trigger_kind,
 'triggeredBy',(SELECT jsonb_build_object('id',ta.id,'name',ta.name) FROM account ta WHERE ta.id=%[1]s.triggered_by),
 'reviewedBy',(SELECT jsonb_build_object('id',ra.id,'name',ra.name) FROM account ra WHERE ra.id=%[1]s.reviewed_by),
 'reviewedAt',%[1]s.reviewed_at,
 'reviewConclusion',%[1]s.review_conclusion,
 'reviewAction',%[1]s.review_action,
 'reviewNote',%[1]s.review_note,
 'createdAt',%[1]s.created_at,
 'updatedAt',%[1]s.updated_at) END`, cu)
}

// SeveritySQL computes the four-tier severity label (plus unscored) from a.score.
const SeveritySQL = `CASE WHEN a.score IS NULL OR a.score<=0 THEN 'unscored'
 WHEN a.score>=9.0 THEN 'critical'
 WHEN a.score>=7.0 THEN 'high'
 WHEN a.score>=4.0 THEN 'medium'
 ELSE 'low' END`

const alertCodeUsageVerdict = `(SELECT CASE min(CASE cu.verdict
  WHEN 'used' THEN 1 WHEN 'possibly_used' THEN 2 WHEN 'pending' THEN 3 WHEN 'undetermined' THEN 4 WHEN 'not_used' THEN 5
 END)
 WHEN 1 THEN 'used' WHEN 2 THEN 'possibly_used' WHEN 3 THEN 'pending' WHEN 4 THEN 'undetermined' WHEN 5 THEN 'not_used' END
 FROM alert_version x JOIN code_usage_assessment cu ON cu.assessment_id=x.assessment_id AND cu.superseded_at IS NULL
 WHERE x.alert_id=a.id)`

// CodeUsageVerdictSQL exposes the aggregated stage-2 verdict SQL expression for alert a.
const CodeUsageVerdictSQL = alertCodeUsageVerdict

var allowedCodeUsageTokens = []string{"used", "possibly_used", "not_used", "undetermined", "pending", "unanalyzed"}

// ParseCodeUsageFilter parses a single or comma-separated ?codeUsage=... value.
func ParseCodeUsageFilter(raw string) (verdicts []string, includeUnanalyzed bool, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, false, nil
	}
	for tok := range strings.SplitSeq(trimmed, ",") {
		tok = strings.TrimSpace(tok)
		if !slices.Contains(allowedCodeUsageTokens, tok) {
			return nil, false, identity.Invalid
		}
		if tok == "unanalyzed" {
			includeUnanalyzed = true
		} else if !slices.Contains(verdicts, tok) {
			verdicts = append(verdicts, tok)
		}
	}
	return verdicts, includeUnanalyzed, nil
}

const item = `jsonb_build_object('id',a.id,'kind',CASE WHEN a.environment_id IS NULL THEN 'build' ELSE 'production' END,'state',a.state,'standing',a.standing,
 'urgency',a.urgency,'score',a.score,'kev',a.kev,'version',a.version,'openedAt',a.opened_at,'closedAt',a.closed_at,'acceptedUntil',a.accepted_until,
 'codeUsageVerdict',` + alertCodeUsageVerdict + `,
 'service',jsonb_build_object('id',s.id,'name',s.name),'vulnerability',jsonb_build_object('id',v.id,'key',v.key),
 'environment',CASE WHEN e.id IS NOT NULL THEN jsonb_build_object('id',e.id,'name',e.name,'state',e.state,'completeAt',e.complete_at) END,
 'assignee',CASE WHEN p.id IS NOT NULL THEN jsonb_build_object('id',p.id,'name',p.name) END,
 'pending',EXISTS(SELECT FROM risk_request WHERE alert_id=a.id AND decision IS NULL),
 'versions',(SELECT jsonb_agg(jsonb_build_object('id',b.id,'name',b.name,'version',b.version,'state',x.state) ORDER BY x.state,b.id)
  FROM alert_version x JOIN build b ON b.id=x.build_id WHERE x.alert_id=a.id))`

const tables = ` FROM alert a JOIN service s ON s.id=a.service_id JOIN vulnerability v ON v.id=a.vulnerability_id
 LEFT JOIN environment e ON e.id=a.environment_id LEFT JOIN account p ON p.id=a.assignee_id `

// Line renders one alert a for lists that mix services, with LineTables joined.
const Line = `jsonb_build_object('id',a.id,'state',a.state,'urgency',a.urgency,'score',a.score,'kev',a.kev,'openedAt',a.opened_at,'closedAt',a.closed_at,'acceptedUntil',a.accepted_until,
 'codeUsageVerdict',` + alertCodeUsageVerdict + `,'severity',` + SeveritySQL + `,
 'vulnerability',jsonb_build_object('id',v.id,'key',v.key),'service',jsonb_build_object('id',s.id,'name',s.name),'environment',e.name,
 'assignee',CASE WHEN p.id IS NOT NULL THEN jsonb_build_object('id',p.id,'name',p.name) END)`

const LineTables = ` JOIN service s ON s.id=a.service_id JOIN vulnerability v ON v.id=a.vulnerability_id LEFT JOIN environment e ON e.id=a.environment_id LEFT JOIN account p ON p.id=a.assignee_id `

func list(c *identity.Call) (any, error) {
	f := c.Filter("SELECT a.id FROM alert a WHERE a.service_id IN (SELECT id FROM visible_services($1))", c.AccountID)
	f.Add("service", "a.service_id::text=$?")
	f.Add("state", "(a.state=$? OR $?='active' AND a.closed_at IS NULL)")
	f.Add("urgency", "a.urgency=$?")
	f.Add("kind", "($?='build')=(a.build_id IS NOT NULL)")
	if sev := strings.TrimSpace(c.Req.URL.Query().Get("severity")); sev != "" {
		switch sev {
		case "critical":
			f.Query += " AND a.score>=9.0"
		case "high":
			f.Query += " AND a.score>=7.0 AND a.score<9.0"
		case "medium":
			f.Query += " AND a.score>=4.0 AND a.score<7.0"
		case "low":
			f.Query += " AND a.score>0 AND a.score<4.0"
		case "unscored":
			f.Query += " AND (a.score IS NULL OR a.score<=0)"
		default:
			return nil, identity.Invalid
		}
	}
	verdicts, includeUnanalyzed, err := ParseCodeUsageFilter(c.Req.URL.Query().Get("codeUsage"))
	if err != nil {
		return nil, err
	}
	switch {
	case len(verdicts) > 0 && includeUnanalyzed:
		f.Args = append(f.Args, verdicts)
		f.Query += fmt.Sprintf(" AND (%[1]s=ANY($%[2]d::text[]) OR %[1]s IS NULL)", alertCodeUsageVerdict, len(f.Args))
	case len(verdicts) > 0:
		f.Args = append(f.Args, verdicts)
		f.Query += fmt.Sprintf(" AND %s=ANY($%d::text[])", alertCodeUsageVerdict, len(f.Args))
	case includeUnanalyzed:
		f.Query += fmt.Sprintf(" AND %s IS NULL", alertCodeUsageVerdict)
	}
	f.Add("mine", "$?::text<>'' AND a.assignee_id=$1")
	f.Add("pending", "$?::text<>'' AND EXISTS(SELECT FROM risk_request WHERE alert_id=a.id AND decision IS NULL)")
	if q := strings.TrimSpace(c.Req.URL.Query().Get("q")); q != "" {
		f.Args = append(f.Args, intelligence.Names(q))
		f.Query += fmt.Sprintf(" AND a.vulnerability_id IN (SELECT id FROM vulnerability WHERE key=ANY($%[1]d) UNION SELECT vulnerability_id FROM vulnerability_alias WHERE alias=ANY($%[1]d))", len(f.Args))
	}
	return c.Newest(f.Query, "SELECT "+item+tables+"WHERE a.id=batch.id", f.Args...)
}

// caller holds what the present account may do with one alert.
type caller struct {
	service, vulnerability, version int64
	state, standing                 string
	assignee                        *int64
	work, request, requestPending   bool
}

// find answers 404 outside of the visible services. The owning team leads the
// request for an accepted risk. Security stands in while no team owns it.
func find(c *identity.Call, id int64) (x caller, err error) {
	err = c.Row(`SELECT a.service_id,s.can_work,s.can_manage OR s.owner_id IS NULL AND s.can_deploy,a.state,a.version,a.vulnerability_id,a.standing,a.assignee_id,
 EXISTS(SELECT FROM risk_request WHERE alert_id=a.id AND decision IS NULL)
 FROM alert a JOIN visible_services($1) s ON s.id=a.service_id WHERE a.id=$2`, c.AccountID, id).
		Scan(&x.service, &x.work, &x.request, &x.state, &x.version, &x.vulnerability, &x.standing, &x.assignee, &x.requestPending)
	return x, err
}

// current reads the evidence about one alert, as Reconcile sees it.
func current(c *identity.Call, id int64, x caller) (*facts, *alert, error) {
	f, err := load(c, c.Tx, Change{Services: []int64{x.service}, Vulnerabilities: []int64{x.vulnerability}})
	if err != nil {
		return nil, nil, err
	}
	at := slices.IndexFunc(f.alerts, func(a *alert) bool { return a.ID == id })
	if at < 0 {
		return nil, nil, identity.Conflict
	}
	return f, f.alerts[at], nil
}

// LoadBlockers returns the current closing blockers for an active alert.
func LoadBlockers(ctx context.Context, tx pgx.Tx, serviceID, vulnerabilityID, alertID int64, state string) ([]Blocker, error) {
	if slices.Contains(final, state) {
		return []Blocker{}, nil
	}
	f, err := load(ctx, tx, Change{Services: []int64{serviceID}, Vulnerabilities: []int64{vulnerabilityID}})
	if err != nil {
		return nil, err
	}
	at := slices.IndexFunc(f.alerts, func(a *alert) bool { return a.ID == alertID })
	if at < 0 {
		return []Blocker{}, nil
	}
	return f.blockers(f.alerts[at]), nil
}

func detail(c *identity.Call) (any, error) {
	x, err := find(c, c.ID())
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.Row("SELECT "+item+`||jsonb_build_object('waitingSince',a.waiting_since,
 'versions',(SELECT jsonb_agg(jsonb_build_object('id',b.id,'name',b.name,'version',b.version,'state',x.state,'changedAt',x.changed_at,'sbomId',b.revision_id,
   'count',d.instances,'status',d.status,'source',`+SourceCoordinatesSQL("b")+`,
   'assessment',CASE WHEN w.id IS NOT NULL THEN jsonb_build_object('id',w.id,'verdict',w.verdict,'reason',w.reason,
    'component',o.name||coalesce(' '||nullif(o.version,''),'')) END,
   'codeUsage',`+CodeUsageSelectSQL("cu", "b")+`) ORDER BY x.state,b.id)
  FROM alert_version x JOIN build b ON b.id=x.build_id LEFT JOIN deployed_version d ON d.environment_id=a.environment_id AND d.build_name=b.name
  LEFT JOIN assessment w ON w.id=x.assessment_id LEFT JOIN component_occurrence o ON o.id=w.component_id
  LEFT JOIN code_usage_assessment cu ON cu.assessment_id=w.id AND cu.superseded_at IS NULL WHERE x.alert_id=a.id),
 'conflicts',coalesce(e.conflicts,'[]'),
 'predecessor',(SELECT jsonb_build_object('id',o.id,'state',o.state,'closedAt',o.closed_at) FROM alert o WHERE o.id=a.predecessor_id),
 'successor',(SELECT jsonb_build_object('id',o.id,'state',o.state,'closedAt',o.closed_at) FROM alert o WHERE o.id=coalesce(a.successor_id,(SELECT min(id) FROM alert WHERE predecessor_id=a.id))),
 'requests',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',r.id,'builds',(SELECT jsonb_agg(name ORDER BY id) FROM build WHERE id=ANY(r.builds)),'rationale',r.rationale,
   'expiresAt',r.expires_at,'requestedBy',jsonb_build_object('id',q.id,'name',q.name),'requestedAt',r.requested_at,'decision',r.decision,
   'decidedBy',CASE WHEN w.id IS NOT NULL THEN jsonb_build_object('id',w.id,'name',w.name) END,'decidedAt',r.decided_at,'reason',r.reason) ORDER BY r.id DESC),'[]')
  FROM risk_request r JOIN account q ON q.id=r.requested_by LEFT JOIN account w ON w.id=r.decided_by WHERE r.alert_id=a.id))`+tables+"WHERE a.id=$1", c.ID()).Scan(&out)
	if err != nil {
		return nil, err
	}
	out["canWork"] = x.work
	out["blockers"], out["actions"] = []Blocker{}, []string{}
	if slices.Contains(final, x.state) {
		return out, nil
	}
	f, a, err := current(c, c.ID(), x)
	if err != nil {
		return nil, err
	}
	blocked := f.blockers(a)
	out["blockers"] = blocked
	actions := []string{}
	if x.work {
		for _, name := range slices.Sorted(maps.Keys(transitions)) {
			if transitions[name].allows(x.state) && a.closable(name, blocked) == nil {
				actions = append(actions, name)
			}
		}
	}
	if x.request && slices.Contains(requestable, x.state) && x.standing != cleared && !x.requestPending {
		actions = append(actions, "request")
	}
	if x.requestPending && c.Has("security_admin") {
		var own bool
		if err = c.Row("SELECT requested_by=$2 FROM risk_request WHERE alert_id=$1 AND decision IS NULL", c.ID(), c.AccountID).Scan(&own); err != nil {
			return nil, err
		}
		if !own {
			actions = append(actions, "decide")
		}
	}
	out["actions"] = actions
	return out, nil
}

func activities(c *identity.Call) (any, error) {
	if _, err := find(c, c.ID()); err != nil {
		return nil, err
	}
	return c.Newest("SELECT id FROM alert_activity WHERE alert_id=$1", `SELECT jsonb_build_object('id',t.id,'action',t.action,'from',t.from_state,'to',t.to_state,
 'actor',CASE WHEN p.id IS NOT NULL THEN jsonb_build_object('id',p.id,'name',p.name) END,'note',t.note,'detail',t.detail,'at',t.created_at)
 FROM alert_activity t LEFT JOIN account p ON p.id=t.account_id WHERE t.id=batch.id`, c.ID())
}

// Page records before expanding their evidence. A later SBOM revision must
// never change the component versions shown for a past remediation.
func remediations(c *identity.Call) (any, error) {
	if _, err := find(c, c.ID()); err != nil {
		return nil, err
	}
	return c.Ordered(`SELECT id,row_number() OVER (ORDER BY effective_at DESC,id DESC) AS place
 FROM alert_remediation WHERE alert_id=$1`, `SELECT jsonb_build_object(
 'id',r.id,'source',r.source,'effectiveAt',r.effective_at,'recordedAt',r.recorded_at,'observedAt',r.observed_at,
 'receivedAt',r.received_at,'reportId',r.report_id,'invalidatedAt',r.invalidated_at,'invalidReason',r.invalid_reason,
 'details',(SELECT coalesce(jsonb_agg(jsonb_build_object(
   'side',d.side,'buildId',d.build_id,'buildName',d.build_name,'version',d.version,'commitSha',d.commit_sha,
   'assessmentId',d.assessment_id,'artifactType',d.artifact_type,'artifactDigest',d.artifact_digest,
   'revisionId',d.revision_id,'purl',d.purl,'componentVersion',d.component_version,'reason',d.reason)
   ORDER BY d.side DESC,d.build_id,d.revision_id,d.purl,d.component_version,d.reason),'[]')
   FROM alert_remediation_detail d WHERE d.remediation_id=r.id))
 FROM alert_remediation r WHERE r.id=batch.id`, c.ID())
}

// assignees lists the accounts that may work on the service of this alert.
func assignees(c *identity.Call) (any, error) {
	x, err := find(c, c.ID())
	if err != nil {
		return nil, err
	}
	if !x.work {
		return nil, identity.Forbidden
	}
	return c.Page(`SELECT p.id,jsonb_build_object('id',p.id,'name',p.name) FROM account p WHERE p.enabled
 AND EXISTS(SELECT FROM visible_services(p.id) s WHERE s.id=$1 AND s.can_work)`, x.service)
}

type transition struct {
	from []string
	to   string // Empty keeps the state.
}

func (t transition) allows(state string) bool { return slices.Contains(t.from, state) }

var (
	final       = []string{closed, excluded, promoted}
	requestable = []string{working, review}
	transitions = map[string]transition{
		"acknowledge": {[]string{open}, acknowledged},
		"start":       {[]string{acknowledged}, working},
		"fix":         {[]string{working}, fixed},
		// Ends an acceptance early, or continues after a review or failed fix.
		"resume":  {[]string{fixed, accepted, review}, working},
		"verify":  {[]string{fixed}, closed},
		"exclude": {[]string{working, fixed, review}, excluded},
		"assign":  {[]string{acknowledged, working, fixed, accepted, review}, ""},
		"note":    {[]string{open, acknowledged, working, fixed, accepted, review}, ""},
	}
)

// closable refuses to close without proof. It keeps an exit from production
// and an explicit exclusion apart, since they are different reasons.
func (a *alert) closable(action string, blocked []blocker) error {
	left, ruledOut := a.proof()
	switch {
	case action == "verify" && len(blocked) > 0:
		return identity.Problem{Status: 409, Code: "not_proven", Message: "證據尚不足以確認受影響版本已全數退出。"}
	case action == "verify" && !left:
		return identity.Problem{Status: 409, Code: "not_a_fix", Message: "沒有版本退出，請改用「確認不受影響」結案。"}
	case action == "exclude" && !ruledOut:
		return identity.Problem{Status: 409, Code: "not_excluded", Message: "尚無證據排除所有版本，請先由資安團隊覆核判定。"}
	}
	return nil
}

func validText(text string, required bool) bool {
	return (!required || text != "") && utf8.RuneCountInString(text) <= 2000 && !strings.ContainsRune(text, 0)
}

// hold locks the service before the alert, in the order of Reconcile, and
// refuses a change that was decided on an outdated view.
func hold(c *identity.Call, id, version int64) (caller, error) {
	x, err := find(c, id)
	if err != nil {
		return x, err
	}
	if err = lock(c, c.Tx, []int64{x.service}); err != nil {
		return x, err
	}
	if _, err = c.Tx.Exec(c, "SELECT id FROM alert WHERE id=$1 FOR NO KEY UPDATE", id); err != nil {
		return x, err
	}
	if x, err = find(c, id); err == nil && x.version != version {
		err = identity.Conflict
	}
	return x, err
}

func act(c *identity.Call) (any, error) {
	var in struct {
		Version      int64
		Action, Note string
		AssigneeID   *int64
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	in.Note = strings.TrimSpace(in.Note)
	step, known := transitions[in.Action]
	if !known || !validText(in.Note, in.Action == "note") || (in.AssigneeID != nil) != (in.Action == "assign") {
		return nil, identity.Invalid
	}
	x, err := find(c, c.ID())
	if err != nil {
		return nil, err
	}
	if !x.work {
		return nil, identity.Forbidden
	}
	if x, err = hold(c, c.ID(), in.Version); err != nil {
		return nil, err
	}
	if !step.allows(x.state) {
		return nil, identity.Problem{Status: 409, Code: "wrong_state", Message: "目前狀態不能執行這項操作，請重新載入。"}
	}
	note := map[string]any{}
	if in.Action == "verify" || in.Action == "exclude" {
		f, a, err := current(c, c.ID(), x)
		if err != nil {
			return nil, err
		}
		if err = a.closable(in.Action, f.blockers(a)); err != nil {
			return nil, err
		}
		note = f.closing(a)
	}
	assignee := x.assignee
	switch {
	case in.Action == "acknowledge":
		assignee = &c.AccountID
	case in.AssigneeID != nil:
		var name string
		err = c.Row(`SELECT p.name FROM account p WHERE p.id=$1 AND p.enabled AND EXISTS(SELECT FROM visible_services(p.id) s WHERE s.id=$2 AND s.can_work)`, *in.AssigneeID, x.service).Scan(&name)
		if err == pgx.ErrNoRows {
			return nil, identity.Invalid
		}
		if err != nil {
			return nil, err
		}
		assignee, note["assignee"] = in.AssigneeID, name
	}
	to := step.to
	if to == "" {
		to = x.state
	}
	if err = move(c, c.ID(), x.state, to, in.Action, in.Note, note, assignee, nil); err != nil {
		return nil, err
	}
	return c.Changed("alert."+in.Action, c.ID())
}

// closing keeps the evidence that justified the end of an alert.
func (f *facts) closing(a *alert) map[string]any {
	versions := map[string]string{}
	for id, state := range a.Versions {
		versions[f.builds[id].Name] = state
	}
	out := map[string]any{"versions": versions}
	if a.Environment != nil {
		p := f.places[*a.Environment]
		running := map[string]*int{}
		for _, d := range p.Versions {
			running[d.Name] = d.Count
		}
		out["completeAt"], out["running"] = p.CompleteAt, running
	}
	return out
}

// move changes the state together with its line in the history. A request that
// no longer fits the state ends with it.
func move(c *identity.Call, id int64, from, to, action, note string, detail map[string]any, assignee *int64, until *time.Time) error {
	_, err := c.Tx.Exec(c, `WITH a AS (UPDATE alert SET state=$3,version=version+1,assignee_id=$7,accepted_until=CASE WHEN $3='accepted' THEN coalesce($8,accepted_until) END,
  waiting_since=CASE WHEN $3='open' THEN waiting_since END,closed_at=CASE WHEN $9 THEN now() END WHERE id=$1),
 r AS (UPDATE risk_request SET decision='withdrawn',decided_at=now() WHERE alert_id=$1 AND decision IS NULL AND NOT $10)
 INSERT INTO alert_activity(alert_id,action,from_state,to_state,account_id,note,detail)
 VALUES($1,$4,CASE WHEN $2<>$3 THEN $2 END,CASE WHEN $2<>$3 THEN $3 END,$11,nullif($5,''),$6)`,
		id, from, to, action, note, detail, assignee, until, slices.Contains(final, to), slices.Contains(requestable, to), c.AccountID)
	return err
}

// maxTerm keeps an accepted risk from turning into a permanent exception.
const maxTerm = 366 * 24 * time.Hour

func requestRisk(c *identity.Call) (any, error) {
	var in struct {
		Version   int64
		Builds    []int64
		Rationale string
		ExpiresAt time.Time
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	in.Rationale = strings.TrimSpace(in.Rationale)
	if len(in.Builds) == 0 || !validText(in.Rationale, true) {
		return nil, identity.Invalid
	}
	if now := time.Now(); !in.ExpiresAt.After(now) || in.ExpiresAt.After(now.Add(maxTerm)) {
		return nil, identity.Problem{Status: 422, Code: "term", Message: "到期時間須晚於現在，最長一年。"}
	}
	x, err := find(c, c.ID())
	if err != nil {
		return nil, err
	}
	if !x.request {
		return nil, identity.Forbidden
	}
	if x, err = hold(c, c.ID(), in.Version); err != nil {
		return nil, err
	}
	if !slices.Contains(requestable, x.state) || x.standing == cleared {
		return nil, identity.Problem{Status: 409, Code: "wrong_state", Message: "處理中或重新審查的告警才能申請接受風險。"}
	}
	slices.Sort(in.Builds)
	in.Builds = slices.Compact(in.Builds)
	if err = inScope(c, c.ID(), in.Builds, 422); err != nil {
		return nil, err
	}
	var id int64
	err = c.Row("INSERT INTO risk_request(alert_id,builds,rationale,expires_at,requested_by) VALUES($1,$2,$3,$4,$5) RETURNING id",
		c.ID(), in.Builds, in.Rationale, in.ExpiresAt, c.AccountID).Scan(&id)
	if err != nil {
		return nil, err
	}
	if err = move(c, c.ID(), x.state, x.state, "risk_requested", in.Rationale, map[string]any{"expiresAt": in.ExpiresAt}, x.assignee, nil); err != nil {
		return nil, err
	}
	return c.Changed("risk.request", id)
}

// inScope requires that the accepted range is exactly what is affected now.
func inScope(c *identity.Call, alert int64, builds []int64, status int) error {
	var same bool
	err := c.Row("SELECT coalesce(array_agg(build_id ORDER BY build_id),'{}')=$2 FROM alert_version WHERE alert_id=$1 AND state='affected'", alert, builds).Scan(&same)
	if err == nil && !same {
		err = identity.Problem{Status: status, Code: "scope", Message: "適用範圍須涵蓋目前所有受影響版本，且不含其他版本。"}
	}
	return err
}

func decideRisk(c *identity.Call) (any, error) {
	var in struct {
		Version int64
		Approve *bool
		Reason  string
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Approve == nil || !validText(in.Reason, true) {
		return nil, identity.Invalid
	}
	var alert int64
	if err := c.Row("SELECT alert_id FROM risk_request WHERE id=$1", c.ID()).Scan(&alert); err != nil {
		return nil, err
	}
	x, err := hold(c, alert, in.Version)
	if err != nil {
		return nil, err
	}
	var requester int64
	var builds []int64
	var until time.Time
	var decision *string
	err = c.Row("SELECT requested_by,builds,expires_at,decision FROM risk_request WHERE id=$1", c.ID()).Scan(&requester, &builds, &until, &decision)
	if err != nil {
		return nil, err
	}
	if requester == c.AccountID {
		return nil, identity.Problem{Status: 403, Code: "own_request", Message: "不能核准自己提出的申請。"}
	}
	if decision != nil {
		return nil, identity.Conflict
	}
	verdict, action, to, term := "rejected", "risk_rejected", x.state, (*time.Time)(nil)
	if *in.Approve {
		if err = inScope(c, alert, builds, 409); err != nil {
			return nil, err
		}
		if !until.After(time.Now()) {
			return nil, identity.Problem{Status: 409, Code: "term", Message: "申請的期限已過，請重新申請。"}
		}
		verdict, action, to, term = "approved", "risk_approved", accepted, &until
	}
	if _, err = c.Tx.Exec(c, "UPDATE risk_request SET decision=$2,decided_by=$3,decided_at=now(),reason=$4 WHERE id=$1", c.ID(), verdict, c.AccountID, in.Reason); err != nil {
		return nil, err
	}
	if err = move(c, alert, x.state, to, action, in.Reason, map[string]any{"expiresAt": until}, x.assignee, term); err != nil {
		return nil, err
	}
	return c.Changed("risk."+verdict, c.ID())
}
