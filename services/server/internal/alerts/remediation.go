package alerts

import (
	"context"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// A single representative assessment on alert_version isn't enough when a
// vulnerability covers several packages or versions. Keep the original set
// through later revisions, until an actual return starts a new period.
// A rolling update can advance the last observation without changing standing.
func captureHits(ctx context.Context, tx pgx.Tx, change Change) error {
	_, err := tx.Exec(ctx, `WITH observed AS (
 SELECT v.alert_id,v.build_id,d.observed_at,
 ARRAY(SELECT DISTINCT id FROM (
   SELECT unnest(v.hit_ids) AS id
   UNION ALL
   SELECT h.id FROM assessment h WHERE h.revision_id=b.revision_id AND h.vulnerability_id=a.vulnerability_id
    AND h.verdict='confirmed' AND h.superseded_at IS NULL
    AND NOT EXISTS (SELECT FROM assessment old WHERE old.id=ANY(v.hit_ids) AND old.component_id=h.component_id)
 ) hits ORDER BY id) AS ids
 FROM alert a JOIN deployed_version d ON d.environment_id=a.environment_id
 JOIN build b ON b.service_id=a.service_id AND b.name=d.build_name
 JOIN alert_version v ON v.alert_id=a.id AND v.build_id=b.id
 WHERE a.service_id=ANY($1) AND ($2::bigint[] IS NULL OR a.vulnerability_id=ANY($2))
 AND a.closed_at IS NULL AND v.state='affected' AND d.status='running'
 )
 UPDATE alert_version v SET in_period=true,hit_ids=o.ids,last_seen=greatest(v.last_seen,o.observed_at)
 FROM observed o WHERE v.alert_id=o.alert_id AND v.build_id=o.build_id
 AND (NOT v.in_period OR v.hit_ids IS DISTINCT FROM o.ids OR v.last_seen IS NULL OR v.last_seen<o.observed_at)`, change.Services, change.Vulnerabilities)
	return err
}

type remediation struct {
	before, after       []int64
	gaps                map[int64]string
	report              int64
	effective, lastSeen time.Time
}

// Legacy snapshots lack deployment timestamps and may only carry imageDigest.
// Preserve their manual workflow. Once a record exists, evidence cannot be
// downgraded to the legacy check by switching off automatic writes.
func (f *facts) strict(a *alert) bool {
	versions := f.places[*a.Environment].Versions
	return a.hasHistory || len(versions) == 0 || slices.ContainsFunc(versions, func(d deployed) bool { return d.Modern })
}

// Load all candidate cases in one query. The LEFT joins are intentional: a
// missing occurrence or missing judgement is never an explicit exclusion.
func (f *facts) loadRemediation(ctx context.Context, tx pgx.Tx) error {
	cases := map[int64]*alert{}
	var ids []int64
	for _, a := range f.alerts {
		if !a.active() || a.Environment == nil || !f.strict(a) {
			continue
		}
		p := f.places[*a.Environment]
		if !p.Production || p.State != "confirmed" {
			continue
		}
		a.proofData = &remediation{gaps: map[int64]string{}}
		cases[a.ID] = a
		ids = append(ids, a.ID)
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `WITH original AS MATERIALIZED (
 SELECT v.alert_id,v.last_seen,h.id,c.identity,c.package_key,c.purl,c.version
 FROM alert_version v
 LEFT JOIN LATERAL unnest(v.hit_ids) i(id) ON true
 LEFT JOIN assessment h ON h.id=i.id AND h.verdict='confirmed'
 LEFT JOIN sbom_revision s ON s.id=h.revision_id AND s.build_id=v.build_id
 LEFT JOIN component_occurrence c ON c.id=h.component_id AND c.revision_id=s.id
 WHERE v.alert_id=ANY($1) AND v.in_period
 ), packages AS (
 SELECT DISTINCT alert_id,identity,package_key FROM original
 )
 SELECT alert_id,0::bigint,coalesce(id,0),
 CASE WHEN purl IS NULL OR version='' OR package_key IS NULL THEN 'no_exclusion'
 WHEN last_seen IS NULL THEN 'unknown_deployment_time' ELSE '' END,last_seen FROM original
 UNION ALL
 SELECT x.id,b.id,coalesce(h.id,0),
 CASE WHEN c.id IS NULL THEN 'missing_component'
 WHEN c.purl IS NOT NULL AND c.version<>'' AND h.verdict='not_affected'
 AND NOT h.disputed AND h.reason IN ('version_fixed','version_excluded') THEN ''
 ELSE 'no_exclusion' END,NULL
 FROM packages o JOIN alert x ON x.id=o.alert_id
 JOIN deployed_version d ON d.environment_id=x.environment_id
 JOIN build b ON b.service_id=x.service_id AND b.name=d.build_name
 LEFT JOIN component_occurrence c ON c.revision_id=b.revision_id AND c.package_key=o.package_key AND c.identity=o.identity
 LEFT JOIN assessment h ON h.component_id=c.id AND h.revision_id=b.revision_id AND h.vulnerability_id=x.vulnerability_id AND h.superseded_at IS NULL
 ORDER BY 1,2,3`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, build, assessment int64
		var gap string
		var seen *time.Time
		if err := rows.Scan(&id, &build, &assessment, &gap, &seen); err != nil {
			return err
		}
		r := cases[id].proofData
		if seen != nil && seen.After(r.lastSeen) {
			r.lastSeen = *seen
		}
		if gap != "" {
			r.gaps[build] = gap
		} else if build == 0 {
			r.before = append(r.before, assessment)
		} else {
			r.after = append(r.after, assessment)
		}
	}
	return rows.Err()
}

func (f *facts) remediationBlockers(a *alert) []Blocker {
	p, r := f.places[*a.Environment], a.proofData
	if len(p.Versions) == 0 {
		return []Blocker{{"no_instances", []string{}}}
	}
	if r != nil && r.gaps[0] != "" {
		return []Blocker{{r.gaps[0], []string{}}}
	}
	if r == nil || len(r.before) == 0 {
		return []Blocker{{"no_exclusion", []string{}}}
	}
	out := []Blocker{}
	var report int64
	var effective time.Time
	for _, d := range p.Versions {
		code := ""
		switch {
		case d.Count == nil || *d.Count <= 0:
			code = "no_instances"
		case !d.Artifact:
			code = "missing_artifact"
		case !d.Coordinates:
			code = "incomplete_coordinates"
		case !d.Snapshot || d.DeployedAt == nil || r.lastSeen.IsZero() || !d.DeployedAt.After(r.lastSeen):
			code = "unknown_deployment_time"
		case report != 0 && (report != d.Report || !effective.Equal(*d.DeployedAt)):
			code = "unknown_deployment_time"
		case a.Versions[*d.Build] != "":
			code = "no_exclusion"
		default:
			report, effective = d.Report, *d.DeployedAt
			code = r.gaps[*d.Build]
		}
		if code != "" {
			out = append(out, Blocker{code, []string{d.Name}})
		}
	}
	if len(out) == 0 && len(r.after) == 0 {
		return []Blocker{{"no_exclusion", []string{}}}
	}
	r.report, r.effective = report, effective
	return out
}

func (f *facts) remediate(a *alert) {
	if a.Environment == nil || (!f.automatic && a.activeRecord == 0) {
		return
	}
	blocked := f.blockers(a)
	if len(blocked) > 0 {
		if a.activeRecord != 0 {
			a.invalidate = blocked[0].Code
			a.log("remediation_invalidated", "", map[string]any{"reason": a.invalidate, "remediationId": a.activeRecord})
		}
		return
	}
	if !f.automatic || a.activeRecord != 0 || a.Standing != cleared || a.State == accepted || a.State == review || !f.strict(a) {
		return
	}
	if left, _ := a.proof(); !left {
		return
	}
	a.record = true
	a.log("remediation_recorded", fixed, map[string]any{"reportId": a.proofData.report, "effectiveAt": a.proofData.effective})
}

func queueRemediation(batch *pgx.Batch, a *alert) {
	if a.invalidate != "" {
		batch.Queue("UPDATE alert_remediation SET invalidated_at=clock_timestamp(),invalid_reason=$2 WHERE id=$1 AND invalidated_at IS NULL", a.activeRecord, a.invalidate)
	}
	if !a.record {
		return
	}
	r := a.proofData
	batch.Queue(`WITH saved AS (
 INSERT INTO alert_remediation(alert_id,service_id,environment_id,vulnerability_id,source,effective_at,observed_at,received_at,report_id)
 SELECT $1,$2,environment_id,$3,'automatic',$4,observed_at,received_at,id FROM deployment_report WHERE id=$5 RETURNING id
 ), items AS (
 SELECT 'before' AS side,unnest($6::bigint[]) AS id UNION ALL SELECT 'after',unnest($7::bigint[])
 )
 INSERT INTO alert_remediation_detail(remediation_id,side,build_id,build_name,version,commit_sha,revision_id,purl,component_version,reason,assessment_id,artifact_type,artifact_digest)
 SELECT saved.id,i.side,b.id,b.name,b.version,coalesce(b.commit_sha,''),h.revision_id,c.purl,c.version,h.reason,h.id,coalesce(b.artifact_type,''),coalesce(b.artifact_digest,'')
 FROM saved CROSS JOIN items i JOIN assessment h ON h.id=i.id JOIN component_occurrence c ON c.id=h.component_id
 JOIN sbom_revision s ON s.id=h.revision_id JOIN build b ON b.id=s.build_id`, a.ID, a.Service, a.Vulnerability, r.effective, r.report, r.before, r.after)
}
