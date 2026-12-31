package deployment

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/artifact"
	"pointer/server/internal/identity"
)

// Production reads the environment names that count as production, separated by
// commas, from PRODUCTION_ENVIRONMENTS. Case does not matter.
func Production() []string {
	names := strings.Split(strings.ToLower(cmp.Or(os.Getenv("PRODUCTION_ENVIRONMENTS"), "production,prod")), ",")
	for i := range names {
		names[i] = strings.TrimSpace(names[i])
	}
	return names
}

// Register adds the deployment endpoints. CD reports with its own credential,
// which is bound to one service and environment.
func Register(m *http.ServeMux, auth *identity.Server, production []string) {
	s := &server{production}
	auth.Route(m, "GET", "services/{id}/environments", "member", 0, classifications)
	auth.Route(m, "PUT", "services/{id}/environments", "member", 4096, classify)
	auth.Route(m, "POST", "services/{id}/deployments/events", "cd", 8<<10, s.event)
	auth.Route(m, "POST", "services/{id}/deployments/snapshots", "cd", 512<<10, s.snapshot)
	auth.Route(m, "POST", "services/{id}/deployments/manual", "member", 512<<10, s.manual)
	auth.Route(m, "GET", "services/{id}/deployments", "member", 0, environments)
	auth.Route(m, "GET", "services/{id}/deployments/reports", "member", 0, reports)
}

type server struct{ production []string }

// entry is a validated report before it is stored.
type entry struct {
	report
	environment, kind, external string
	credential, account         *int64
	evidence                    *string
}

// maxMembers bounds one listing. More versions than this never run side by side.
const maxMembers = 1000

var actions = []string{"deploy", "rollback", "remove"}

func (s *server) event(c *identity.Call) (any, error) {
	var in struct {
		EventID, Environment, Action, BuildID, ImageDigest, ArtifactType, ArtifactDigest string
		DeployedAt                                                                       *time.Time
		ObservedAt                                                                       time.Time
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if !identity.ValidName(in.Environment) {
		return nil, identity.Invalid
	}
	credential, denied, err := c.AuthorizeCD(in.Environment)
	if err != nil || denied != nil {
		return denied, err
	}
	if !slices.Contains(actions, in.Action) || !identity.ValidName(in.EventID) {
		return nil, identity.Invalid
	}
	m := member{Build: in.BuildID, Image: in.ImageDigest, ArtifactType: in.ArtifactType, ArtifactDigest: in.ArtifactDigest, DeployedAt: in.DeployedAt}
	return s.store(c, entry{report: report{Source: "cd", Action: in.Action, Observed: in.ObservedAt, Members: []member{m}},
		environment: in.Environment, kind: "event", external: in.EventID, credential: &credential})
}

func (s *server) snapshot(c *identity.Call) (any, error) {
	var in struct {
		SnapshotID, Environment string
		ObservedAt              time.Time
		Complete                *bool
		Members                 []member
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if !identity.ValidName(in.Environment) {
		return nil, identity.Invalid
	}
	credential, denied, err := c.AuthorizeCD(in.Environment)
	if err != nil || denied != nil {
		return denied, err
	}
	if in.Complete == nil || !identity.ValidName(in.SnapshotID) {
		return nil, identity.Invalid
	}
	return s.store(c, entry{report: report{Source: "cd", Complete: *in.Complete, Observed: in.ObservedAt, Members: in.Members},
		environment: in.Environment, kind: "snapshot", external: in.SnapshotID, credential: &credential})
}

func (s *server) manual(c *identity.Call) (any, error) {
	var allowed bool
	if err := c.Row("SELECT can_deploy FROM visible_services($1) WHERE id=$2", c.AccountID, c.ID()).Scan(&allowed); err != nil {
		return nil, err
	}
	if !allowed {
		return nil, identity.Forbidden
	}
	if err := c.ActiveService(c.ID()); err != nil {
		return nil, err
	}
	var in struct {
		Environment, Evidence string
		ObservedAt            time.Time
		Complete              *bool
		Members               []member
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	key := c.Req.Header.Get("Idempotency-Key")
	if len(key) < 8 || len(key) > 200 {
		return nil, identity.Problem{Status: 422, Code: "idempotency_key", Message: "請提供 8 至 200 字元的 Idempotency-Key。"}
	}
	in.Evidence = strings.TrimSpace(in.Evidence)
	if in.Complete == nil || !identity.ValidName(in.Environment) || in.Evidence == "" || utf8.RuneCountInString(in.Evidence) > 1000 ||
		strings.ContainsRune(in.Evidence, 0) {
		return nil, identity.Invalid
	}
	return s.store(c, entry{report: report{Source: "manual", Complete: *in.Complete, Observed: in.ObservedAt, Members: in.Members},
		environment: in.Environment, kind: "snapshot", external: key, account: &c.AccountID, evidence: &in.Evidence})
}

func (e *entry) validate() error {
	if e.Observed.IsZero() || len(e.Members) > maxMembers || len(e.Members) == 0 && !e.Complete {
		return identity.Invalid
	}
	// A listing from the future would outrank all later evidence.
	if e.Observed.After(time.Now().Add(5 * time.Minute)) {
		return identity.Problem{Status: 422, Code: "observed_in_future", Message: "觀測時間晚於目前時間，請檢查主機校時。"}
	}
	seen := map[string]bool{}
	for i := range e.Members {
		m := &e.Members[i]
		kind, digest, ok := artifact.Normalize(m.Image, m.ArtifactType, m.ArtifactDigest)
		if kind == "image" {
			// Keep the V28 member shape for the stored replay digest.
			m.Image, m.ArtifactType, m.ArtifactDigest = digest, "", ""
		}
		if m.DeployedAt != nil {
			if m.DeployedAt.IsZero() || m.DeployedAt.After(e.Observed) {
				return identity.Invalid
			}
			at := m.DeployedAt.UTC().Truncate(time.Microsecond)
			m.DeployedAt = &at
		}
		if !ok || !identity.ValidName(m.Build) || digest == "" && e.Source == "cd" ||
			e.kind == "snapshot" && (m.Instances == nil || *m.Instances < 0 || *m.Instances > 1_000_000) {
			return identity.Invalid
		}
		if seen[m.Build] {
			return identity.Problem{Status: 422, Code: "duplicate_member", Message: "同一建置識別碼只能列出一次。"}
		}
		seen[m.Build] = true
	}
	slices.SortFunc(e.Members, func(a, b member) int { return cmp.Compare(a.Build, b.Build) })
	return nil
}

// store keeps the report and derives the state of its environment again, all in
// the caller's transaction. A repeated report returns the first result.
func (s *server) store(c *identity.Call, e entry) (any, error) {
	if err := e.validate(); err != nil {
		return nil, err
	}
	// PostgreSQL keeps microseconds. Equal times must also compare equal here.
	e.Observed = e.Observed.UTC().Truncate(time.Microsecond)
	content, _ := json.Marshal([]any{e.Action, e.Complete, e.Observed, e.Members, e.evidence})
	digest := sha256.Sum256(content)
	defaultProduction := slices.Contains(s.production, strings.ToLower(e.environment))
	if _, err := c.Tx.Exec(c, `INSERT INTO environment(service_id,name,production) VALUES($1,$2,$3) ON CONFLICT (service_id,lower(name)) DO NOTHING`,
		c.ID(), e.environment, defaultProduction); err != nil {
		return nil, err
	}
	var environment, id int64
	if err := c.Row("SELECT id FROM environment WHERE service_id=$1 AND lower(name)=lower($2) FOR NO KEY UPDATE", c.ID(), e.environment).Scan(&environment); err != nil {
		return nil, err
	}
	var known []byte
	err := c.Row("SELECT id,digest FROM deployment_report WHERE environment_id=$1 AND source=$2 AND kind=$3 AND external_id=$4",
		environment, e.Source, e.kind, e.external).Scan(&id, &known)
	switch {
	case err == nil && !bytes.Equal(known, digest[:]):
		return nil, identity.Problem{Status: 409, Code: "report_conflict", Message: "相同識別碼已用於不同內容。"}
	case err == nil:
		return answer(c, environment, id)
	case err != pgx.ErrNoRows:
		return nil, err
	}
	err = c.Row(`INSERT INTO deployment_report(environment_id,source,kind,external_id,action,complete,digest,observed_at,credential_id,account_id,evidence)
 VALUES($1,$2,$3,$4,nullif($5,''),$6,$7,$8,$9,$10,$11) RETURNING id`, environment, e.Source, e.kind, e.external, e.Action, e.Complete, digest[:], e.Observed,
		e.credential, e.account, e.evidence).Scan(&id)
	if err != nil {
		return nil, err
	}
	if _, err = c.Tx.CopyFrom(c, pgx.Identifier{"deployment_member"}, []string{"report_id", "build_name", "image_digest", "artifact_type", "artifact_digest", "deployed_at", "instances"},
		pgx.CopyFromSlice(len(e.Members), func(i int) ([]any, error) {
			m := e.Members[i]
			return []any{id, m.Build, optional(m.Image), optional(m.ArtifactType), optional(m.ArtifactDigest), m.DeployedAt, m.Instances}, nil
		})); err != nil {
		return nil, err
	}
	if err = refresh(c, environment, defaultProduction, e.report); err != nil {
		return nil, err
	}
	action := "deployment." + e.kind
	if e.Source == "manual" {
		action = "deployment.manual"
	}
	if _, err = c.Changed(action, id); err != nil {
		return nil, err
	}
	return answer(c, environment, id)
}

func optional(text string) *string {
	if text == "" {
		return nil
	}
	return &text
}

func answer(c *identity.Call, environment, id int64) (any, error) {
	var data json.RawMessage
	err := c.Row("SELECT jsonb_build_object('id',$2::bigint,'state',state,'conflicts',conflicts) FROM environment WHERE id=$1", environment, id).Scan(&data)
	return data, err
}

// evidence reads the reports that decide the state after a new one, and names
// the builds that it may change. Any other build keeps its state.
func evidence(c *identity.Call, environment int64, added report) (reports []report, builds []string, all bool, err error) {
	var listed, manual, from *time.Time
	if err = c.Row(`SELECT (SELECT max(observed_at) FROM deployment_report WHERE environment_id=$1 AND source='cd' AND complete),
 (SELECT max(observed_at) FROM deployment_report WHERE environment_id=$1 AND source='manual' AND complete)`, environment).Scan(&listed, &manual); err != nil {
		return
	}
	// A complete listing says something about every build.
	all = added.Complete
	base := listed
	from = base
	if manual != nil && (listed == nil || manual.After(*listed)) {
		// What CD claimed before a manual listing counts against it: everything
		// since its own listing, or else only its last report.
		base, from = manual, listed
		if listed == nil {
			all = all || added.Source == "cd" && !added.Observed.After(*base)
			if err = c.Row(`SELECT coalesce(max(observed_at),$2) FROM deployment_report
 WHERE environment_id=$1 AND source='cd' AND NOT complete AND observed_at<=$2`, environment, base).Scan(&from); err != nil {
				return
			}
		}
	}
	for _, m := range added.Members {
		builds = append(builds, m.Build)
	}
	if all {
		rows, err := c.Tx.Query(c, `SELECT build_name FROM deployment_fact WHERE environment_id=$1 AND latest_at>=$2
 UNION SELECT m.build_name FROM deployment_report r JOIN deployment_member m ON m.report_id=r.id
  WHERE r.environment_id=$1 AND r.complete AND r.observed_at IN ($3,$4)`, environment, from, base, listed)
		if err != nil {
			return nil, nil, all, err
		}
		if builds, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return nil, nil, all, err
		}
	}
	// Every moment is read as a whole, since reports of one moment can dispute
	// each other. The first one matters only until there is a complete listing.
	rows, err := c.Tx.Query(c, `WITH moment AS (SELECT $3::timestamptz AS at UNION SELECT $4
  UNION SELECT latest_at FROM deployment_fact WHERE environment_id=$1 AND build_name=ANY($2) AND latest_at>=coalesce($5,'-infinity'::timestamptz)
  UNION SELECT min(first_at) FROM deployment_fact WHERE environment_id=$1 AND build_name=ANY($2) AND $5::timestamptz IS NULL GROUP BY build_name)
 SELECT r.id,r.source,coalesce(r.action,''),r.complete,r.observed_at,
  (SELECT coalesce(jsonb_agg(jsonb_build_object('buildId',m.build_name,'imageDigest',coalesce(m.image_digest,''),'artifactType',m.artifact_type,'artifactDigest',m.artifact_digest,'deployedAt',m.deployed_at,'count',m.instances) ORDER BY m.build_name),'[]')
   FROM deployment_member m WHERE m.report_id=r.id AND m.build_name=ANY($2))
 FROM moment JOIN deployment_report r ON r.environment_id=$1 AND r.observed_at=moment.at`, environment, builds, base, listed, from)
	if err != nil {
		return nil, nil, all, err
	}
	reports, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (r report, err error) {
		return r, row.Scan(&r.ID, &r.Source, &r.Action, &r.Complete, &r.Observed, &r.Members)
	})
	return reports, builds, all, err
}

// refresh derives the environment after a new report. The caller holds its lock.
func refresh(c *identity.Call, environment int64, defaultProduction bool, added report) error {
	reports, builds, all, err := evidence(c, environment, added)
	if err != nil {
		return err
	}
	v := derive(reports)
	if !all {
		var before []conflict
		if err = c.Row("SELECT conflicts FROM environment WHERE id=$1", environment).Scan(&before); err != nil {
			return err
		}
		v.keep(before, builds)
	}
	if v.Conflicts == nil {
		v.Conflicts = []conflict{}
	}
	// Resolve under the report lock, including rebuilds that call refresh directly.
	var before, production bool
	if err = c.Row(`WITH setting AS (
 SELECT id,production AS previous,coalesce(production_override,$2) AS effective FROM environment WHERE id=$1)
 UPDATE environment e SET production=s.effective,state=$3,complete_at=$4,conflicts=$5,updated_at=now(),
 classification_version=classification_version+CASE WHEN s.previous<>s.effective THEN 1 ELSE 0 END
 FROM setting s WHERE e.id=s.id RETURNING s.previous,e.production`,
		environment, defaultProduction, v.State, v.CompleteAt, v.Conflicts).Scan(&before, &production); err != nil {
		return err
	}
	if _, err = c.Tx.Exec(c, "DELETE FROM deployed_version WHERE environment_id=$1 AND ($2 OR build_name=ANY($3))", environment, all, builds); err != nil {
		return err
	}
	var active []string
	if _, err = c.Tx.CopyFrom(c, pgx.Identifier{"deployed_version"},
		[]string{"environment_id", "build_name", "image_digest", "artifact_type", "artifact_digest", "deployed_at", "instances", "status", "observed_at", "report_id"},
		pgx.CopyFromSlice(len(v.Versions), func(i int) ([]any, error) {
			x := v.Versions[i]
			if x.Status == running {
				active = append(active, x.Build)
			}
			return []any{environment, x.Build, optional(x.Image), optional(x.ArtifactType), optional(x.ArtifactDigest), x.DeployedAt, x.Instances, x.Status, x.Observed, x.Report}, nil
		})); err != nil {
		return err
	}
	// A build that runs is not retired. The lock orders this against a person
	// who records its retirement at the same moment.
	if _, err = c.Tx.Exec(c, "SELECT FROM build WHERE service_id=$1 AND name=ANY($2) ORDER BY id FOR NO KEY UPDATE", c.ID(), active); err != nil {
		return err
	}
	rows, err := c.Tx.Query(c, `UPDATE build SET row_version=row_version+1,retired_at=NULL,retired_by=NULL,retirement_evidence=NULL
 WHERE service_id=$1 AND name=ANY($2) AND retired_at IS NOT NULL RETURNING id`, c.ID(), active)
	if err != nil {
		return err
	}
	reopened, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	for _, id := range reopened {
		if _, err = c.Changed("build.reopen", id); err != nil {
			return err
		}
	}
	return reassess(c, environment, before, production, reopened)
}

func visible(c *identity.Call) error {
	return c.Row("SELECT id FROM visible_services($1) WHERE id=$2", c.AccountID, c.ID()).Scan(new(int64))
}

// environments lists what may run where, the inventory behind each version and
// its current risks. A version without a matching inventory is a gap, not safe.
func environments(c *identity.Call) (any, error) {
	if err := visible(c); err != nil {
		return nil, err
	}
	var data json.RawMessage
	err := c.Row(`SELECT jsonb_build_object('items',coalesce(jsonb_agg(jsonb_build_object('id',e.id,'name',e.name,'production',e.production,'state',e.state,
  'completeAt',e.complete_at,'updatedAt',e.updated_at,'conflicts',e.conflicts,'versions',v.items) ORDER BY e.production DESC,e.name),'[]'))
 FROM environment e CROSS JOIN LATERAL (SELECT coalesce(jsonb_agg(jsonb_build_object('buildId',d.build_name,'imageDigest',d.image_digest,'artifactType',d.artifact_type,'artifactDigest',d.artifact_digest,'deployedAt',d.deployed_at,'count',d.instances,
   'status',d.status,'observedAt',d.observed_at,'reportId',d.report_id,'commitSha',b.commit_sha,'version',b.version,'historical',coalesce(b.historical,false),
   'gap',CASE WHEN b.revision_id IS NULL THEN 'no_inventory' WHEN (b.artifact_type,b.artifact_digest)<>(d.artifact_type,d.artifact_digest) THEN 'digest_mismatch'
     WHEN b.artifact_digest IS NULL OR d.artifact_digest IS NULL THEN 'digest_unverified' END,
   'sbomId',b.revision_id,'risks',CASE WHEN b.revision_id IS NOT NULL THEN (SELECT jsonb_build_object('immediate',count(*) FILTER (WHERE a.urgency='immediate'),
     'daily',count(*) FILTER (WHERE a.urgency='daily'),'watch',count(*) FILTER (WHERE a.urgency='watch'),'suspected',count(*) FILTER (WHERE a.verdict='suspected'))
     FROM assessment a WHERE a.revision_id=b.revision_id AND a.superseded_at IS NULL) END) ORDER BY d.build_name),'[]') AS items
  FROM deployed_version d LEFT JOIN build b ON b.service_id=e.service_id AND b.name=d.build_name WHERE d.environment_id=e.id) v
 WHERE e.service_id=$1`, c.ID()).Scan(&data)
	return data, err
}

// reports is the history in order of arrival, including late evidence.
func reports(c *identity.Call) (any, error) {
	if err := visible(c); err != nil {
		return nil, err
	}
	return c.Newest(`SELECT r.id FROM deployment_report r JOIN environment e ON e.id=r.environment_id WHERE e.service_id=$1 AND ($2='' OR e.id::text=$2) AND ($3='' OR r.id::text=$3)`,
		`SELECT jsonb_build_object('id',r.id,'environment',e.name,'source',r.source,'kind',r.kind,'action',r.action,'complete',r.complete,
 'externalId',CASE WHEN r.source='cd' THEN r.external_id END,'observedAt',r.observed_at,'receivedAt',r.received_at,
 'credentialId',r.credential_id,'accountId',r.account_id,'evidence',r.evidence,
 'members',(SELECT coalesce(jsonb_agg(jsonb_build_object('buildId',m.build_name,'imageDigest',m.image_digest,'artifactType',m.artifact_type,'artifactDigest',m.artifact_digest,'deployedAt',m.deployed_at,'count',m.instances) ORDER BY m.build_name),'[]')
  FROM deployment_member m WHERE m.report_id=r.id))
 FROM deployment_report r JOIN environment e ON e.id=r.environment_id WHERE r.id=batch.id`, c.ID(), c.Req.URL.Query().Get("environment"), c.Req.URL.Query().Get("report"))
}
