package reachability

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

// Change identifies which services, vulnerabilities, or builds changed and may
// require stage-2 code usage evaluation.
type Change struct {
	Services, Vulnerabilities, Builds []int64
}

type candidate struct {
	assessmentID int64
	buildID      int64
	serviceID    int64
	vulnID       int64
	componentID  int64
	pkgKey       string
	prodKey      string
	purl         string
	identity     string
	version      string
	repoURL      string
	commitSHA    string
}

// PlanForChange evaluates confirmed, production-running, high/critical
// assessments that do not yet have a current code_usage_assessment.
// Callers must hold appropriate service locks in the surrounding transaction.
func PlanForChange(ctx context.Context, tx pgx.Tx, change Change) error {
	if len(change.Services) == 0 {
		return nil
	}
	var mode string
	if err := tx.QueryRow(ctx, "SELECT mode FROM reachability_setting").Scan(&mode); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT a.id,b.id,b.service_id,coalesce(v.merged_into,a.vulnerability_id),a.component_id,
 coalesce(c.package_key,''),coalesce(c.product_key,''),coalesce(c.purl,''),c.identity,c.version,
 coalesce(b.repo_url,''),coalesce(b.commit_sha,'')
 FROM assessment a
 JOIN sbom_revision r ON r.id=a.revision_id
 JOIN build b ON b.id=r.build_id AND b.revision_id=r.id
 JOIN service s ON s.id=b.service_id AND s.disabled_at IS NULL
 JOIN component_occurrence c ON c.id=a.component_id
 JOIN vulnerability v ON v.id=a.vulnerability_id
 WHERE a.superseded_at IS NULL
   AND a.verdict='confirmed'
   AND a.urgency IN ('immediate','daily')
   AND a.component_id IS NOT NULL
   AND NOT (b.historical AND b.retired_at IS NOT NULL)
   AND b.service_id=ANY($1)
   AND ($2::bigint[] IS NULL OR a.vulnerability_id=ANY($2))
   AND ($3::bigint[] IS NULL OR b.id=ANY($3))
   AND EXISTS(SELECT FROM environment e JOIN deployed_version d ON d.environment_id=e.id
              WHERE e.service_id=b.service_id AND e.production AND d.build_name=b.name)
   AND NOT EXISTS(SELECT FROM code_usage_assessment cu WHERE cu.assessment_id=a.id AND cu.superseded_at IS NULL)
 ORDER BY a.id`, change.Services, change.Vulnerabilities, change.Builds)
	if err != nil {
		return err
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (c candidate, err error) {
		err = r.Scan(&c.assessmentID, &c.buildID, &c.serviceID, &c.vulnID, &c.componentID,
			&c.pkgKey, &c.prodKey, &c.purl, &c.identity, &c.version, &c.repoURL, &c.commitSHA)
		return c, err
	})
	if err != nil || len(list) == 0 {
		return err
	}
	type surfaceLookupKey struct {
		vulnID          int64
		pkgKey, prodKey string
	}
	surfaceCache := make(map[surfaceLookupKey]surfaceRef, len(list))
	for _, c := range list {
		sk := surfaceLookupKey{c.vulnID, c.pkgKey, c.prodKey}
		sf, ok := surfaceCache[sk]
		if !ok {
			sf, err = resolveSurface(ctx, tx, c.vulnID, c.pkgKey, c.prodKey)
			if err != nil {
				return err
			}
			surfaceCache[sk] = sf
		}
		if c.repoURL == "" || c.commitSHA == "" {
			if _, err := tx.Exec(ctx, `INSERT INTO code_usage_assessment
 (assessment_id,build_id,vulnerability_id,package_key,purl,surface_id,surface_revision,verdict,failure_reason,trigger_kind)
 VALUES($1,$2,$3,$4,$5,$6,$7,'undetermined','missing_coordinates','auto')
 ON CONFLICT (assessment_id) WHERE superseded_at IS NULL DO NOTHING`,
				c.assessmentID, c.buildID, c.vulnID, sf.PackageKey, c.purl, sf.ID, sf.Revision); err != nil {
				return err
			}
			continue
		}
		coord := packageCoord(c.purl, c.pkgKey, c.prodKey, c.identity, c.version)
		cacheKey, err := computeCacheKey(ctx, tx, c.serviceID, c.vulnID, c.componentID, coord, sf.Revision, c.repoURL, c.commitSHA)
		if err != nil {
			return err
		}
		hit, err := lookupCache(ctx, tx, cacheKey)
		if err != nil {
			return err
		}
		if hit != nil {
			ev := hit.EvidenceChain
			if len(ev) == 0 {
				ev = json.RawMessage("[]")
			}
			if _, err := tx.Exec(ctx, `INSERT INTO code_usage_assessment
 (assessment_id,build_id,vulnerability_id,package_key,purl,surface_id,surface_revision,verdict,confidence,evidence_chain,search_scope,cache_key,source_hash,cached_from_id,trigger_kind)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'auto')
 ON CONFLICT (assessment_id) WHERE superseded_at IS NULL DO NOTHING`,
				c.assessmentID, c.buildID, c.vulnID, sf.PackageKey, c.purl, hit.SurfaceID, hit.SurfaceRevision,
				hit.Verdict, hit.Confidence, ev, hit.SearchScope, cacheKey, hit.SourceHash, hit.ID); err != nil {
				return err
			}
			continue
		}
		if mode == "off" {
			if _, err := tx.Exec(ctx, `INSERT INTO code_usage_assessment
 (assessment_id,build_id,vulnerability_id,package_key,purl,surface_id,surface_revision,verdict,failure_reason,trigger_kind)
 VALUES($1,$2,$3,$4,$5,$6,$7,'undetermined','agent_not_configured','auto')
 ON CONFLICT (assessment_id) WHERE superseded_at IS NULL DO NOTHING`,
				c.assessmentID, c.buildID, c.vulnID, sf.PackageKey, c.purl, sf.ID, sf.Revision); err != nil {
				return err
			}
			continue
		}
		var cuID int64
		err = tx.QueryRow(ctx, `INSERT INTO code_usage_assessment
 (assessment_id,build_id,vulnerability_id,package_key,purl,surface_id,surface_revision,verdict,trigger_kind)
 VALUES($1,$2,$3,$4,$5,$6,$7,'pending','auto')
 ON CONFLICT (assessment_id) WHERE superseded_at IS NULL DO NOTHING RETURNING id`,
			c.assessmentID, c.buildID, c.vulnID, sf.PackageKey, c.purl, sf.ID, sf.Revision).Scan(&cuID)
		if err != nil {
			if err == pgx.ErrNoRows {
				continue
			}
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO analysis_job(code_usage_id,status) VALUES($1,'queued')", cuID); err != nil {
			return err
		}
	}
	return nil
}
