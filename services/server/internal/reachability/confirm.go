package reachability

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/alerts"
	"pointer/server/internal/identity"
)

func (s *Service) confirm(c *identity.Call) (any, error) {
	var in struct {
		Conclusion string `json:"conclusion"`
		Action     string `json:"action"`
		Note       string `json:"note"`
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	in.Note = strings.TrimSpace(in.Note)
	if in.Note == "" || utf8.RuneCountInString(in.Note) > 2000 || strings.ContainsRune(in.Note, 0) {
		return nil, identity.Invalid
	}
	switch in.Conclusion {
	case "not_used":
		if in.Action == "" {
			in.Action = "exclude"
		}
		if !slices.Contains([]string{"exclude", "downgrade"}, in.Action) {
			return nil, identity.Invalid
		}
	case "used":
		if in.Action != "" {
			return nil, identity.Invalid
		}
	default:
		return nil, identity.Invalid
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
		purl            string
	}
	err = c.Row(`SELECT b.id,coalesce(v.merged_into,a.vulnerability_id),a.component_id,a.superseded_at,a.verdict,
 coalesce(c.package_key,''),coalesce(c.product_key,''),coalesce(c.purl,'')
 FROM assessment a
 JOIN sbom_revision r ON r.id=a.revision_id
 JOIN build b ON b.id=r.build_id
 LEFT JOIN component_occurrence c ON c.id=a.component_id
 LEFT JOIN vulnerability v ON v.id=a.vulnerability_id
 WHERE a.id=$1`, c.ID()).Scan(&a.buildID, &a.vulnID, &a.componentID, &a.supersededAt, &a.verdict,
		&a.pkgKey, &a.prodKey, &a.purl)
	if err != nil {
		return nil, err
	}
	if a.supersededAt != nil || a.verdict != "confirmed" || a.componentID == nil || a.vulnID == 0 {
		return nil, identity.Problem{Status: 409, Code: "wrong_state", Message: "只有目前有效的確認命中判定可進行人工確認。"}
	}

	var cuID int64
	var cuVerdict string
	var oldCacheKey []byte
	err = c.Row(`SELECT id,verdict,cache_key FROM code_usage_assessment
 WHERE assessment_id=$1 AND superseded_at IS NULL FOR UPDATE`, c.ID()).
		Scan(&cuID, &cuVerdict, &oldCacheKey)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	hasExisting := err == nil

	if in.Conclusion == "not_used" {
		if !hasExisting || !slices.Contains([]string{"not_used", "possibly_used", "used"}, cuVerdict) {
			return nil, identity.Problem{Status: 409, Code: "wrong_state", Message: "須先完成程式碼使用分析，才能確認未使用。"}
		}
		if _, err := c.Tx.Exec(c, `UPDATE code_usage_assessment
 SET reviewed_by=$2,reviewed_at=now(),review_conclusion='not_used',review_action=$3,review_note=$4,updated_at=now()
 WHERE id=$1`, cuID, c.AccountID, in.Action, in.Note); err != nil {
			return nil, err
		}
		if err := c.Audit("code_usage.confirm", fmt.Sprint(cuID), "not_used:"+in.Action); err != nil {
			return nil, err
		}
		if err := alerts.Reconcile(c, c.Tx, alerts.Change{
			Services:        []int64{serviceID},
			Vulnerabilities: []int64{a.vulnID},
			Builds:          []int64{a.buildID},
		}); err != nil {
			return nil, err
		}

		if in.Action == "exclude" {
			rows, err := c.Tx.Query(c, `SELECT a.id,a.state FROM alert a JOIN vulnerability v ON v.id=a.vulnerability_id
 WHERE a.service_id=$1 AND coalesce(v.merged_into,v.id)=$2
   AND a.state NOT IN ('closed','excluded','promoted')
   AND a.standing='cleared'
   AND EXISTS(SELECT FROM alert_version x WHERE x.alert_id=a.id AND x.state='excluded')
   AND NOT EXISTS(SELECT FROM alert_version x WHERE x.alert_id=a.id AND x.state NOT IN ('excluded','exited'))
 ORDER BY a.id FOR UPDATE OF a`, serviceID, a.vulnID)
			if err != nil {
				return nil, err
			}
			type target struct {
				id   int64
				from string
			}
			targets, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (t target, err error) {
				return t, r.Scan(&t.id, &t.from)
			})
			if err != nil {
				return nil, err
			}
			for _, t := range targets {
				if _, err := c.Tx.Exec(c, `UPDATE alert
 SET state='excluded',closed_at=now(),waiting_since=NULL,accepted_until=NULL,version=version+1
 WHERE id=$1`, t.id); err != nil {
					return nil, err
				}
				if _, err := c.Tx.Exec(c, `UPDATE risk_request SET decision='withdrawn',decided_at=now()
 WHERE alert_id=$1 AND decision IS NULL`, t.id); err != nil {
					return nil, err
				}
				if _, err := c.Tx.Exec(c, `INSERT INTO alert_activity(alert_id,action,from_state,to_state,account_id,note,detail)
 VALUES($1,'exclude',$2,'excluded',$3,$4,jsonb_build_object('codeUsageId',$5::bigint,'source','code_usage_confirm'))`,
					t.id, t.from, c.AccountID, in.Note, cuID); err != nil {
					return nil, err
				}
			}
		} else {
			// Ensure downgraded alert activity records the confirming actor and note.
			rows, err := c.Tx.Query(c, `SELECT a.id FROM alert a JOIN vulnerability v ON v.id=a.vulnerability_id
 WHERE a.service_id=$1 AND coalesce(v.merged_into,v.id)=$2
   AND a.state NOT IN ('closed','excluded','promoted')
   AND a.urgency='watch'
   AND EXISTS(SELECT FROM alert_version x WHERE x.alert_id=a.id AND x.build_id=$3 AND x.state='affected')
 ORDER BY a.id`, serviceID, a.vulnID, a.buildID)
			if err != nil {
				return nil, err
			}
			alertIDs, err := pgx.CollectRows(rows, pgx.RowTo[int64])
			if err != nil {
				return nil, err
			}
			for _, alertID := range alertIDs {
				tag, err := c.Tx.Exec(c, `UPDATE alert_activity
 SET account_id=$2,note=$3,detail=detail||jsonb_build_object('codeUsageId',$4::bigint,'source','code_usage_confirm')
 WHERE id=(SELECT id FROM alert_activity WHERE alert_id=$1 AND action='code_usage_downgraded' AND account_id IS NULL ORDER BY id DESC LIMIT 1)`,
					alertID, c.AccountID, in.Note, cuID)
				if err != nil {
					return nil, err
				}
				if tag.RowsAffected() == 0 {
					if _, err := c.Tx.Exec(c, `INSERT INTO alert_activity(alert_id,action,account_id,note,detail)
 VALUES($1,'code_usage_downgraded',$2,$3,jsonb_build_object('codeUsageId',$4::bigint,'source','code_usage_confirm'))`,
						alertID, c.AccountID, in.Note, cuID); err != nil {
						return nil, err
					}
				}
			}
		}
		return loadCodeUsage(c, c.Tx, cuID)
	}

	// conclusion == "used": override or record confirmed usage, clear any
	// matching cache_key rows that could feed 'not_used', and reopen alerts.
	if !hasExisting {
		sf, err := resolveSurface(c, c.Tx, a.vulnID, a.pkgKey, a.prodKey)
		if err != nil {
			return nil, err
		}
		if err := c.Row(`INSERT INTO code_usage_assessment
 (assessment_id,build_id,vulnerability_id,package_key,purl,surface_id,surface_revision,verdict,trigger_kind,triggered_by,reviewed_by,reviewed_at,review_conclusion,review_note)
 VALUES($1,$2,$3,$4,$5,$6,$7,'used','manual',$8,$8,now(),'used',$9) RETURNING id`,
			c.ID(), a.buildID, a.vulnID, sf.PackageKey, a.purl, sf.ID, sf.Revision, c.AccountID, in.Note).Scan(&cuID); err != nil {
			return nil, err
		}
	} else {
		if _, err := c.Tx.Exec(c, `UPDATE analysis_job
 SET status='cancelled',finished_at=now(),last_error='human_override'
 WHERE code_usage_id=$1 AND status IN ('queued','dispatched','running')`, cuID); err != nil {
			return nil, err
		}
		if _, err := c.Tx.Exec(c, `UPDATE code_usage_assessment
 SET verdict='used',cache_key=NULL,reviewed_by=$2,reviewed_at=now(),review_conclusion='used',review_action=NULL,review_note=$3,updated_at=now()
 WHERE id=$1`, cuID, c.AccountID, in.Note); err != nil {
			return nil, err
		}
		if len(oldCacheKey) > 0 {
			if _, err := c.Tx.Exec(c, `UPDATE code_usage_assessment
 SET cache_key=NULL,updated_at=now()
 WHERE cache_key=$1 AND review_conclusion IS DISTINCT FROM 'used'`, oldCacheKey); err != nil {
				return nil, err
			}
		}
	}
	if err := c.Audit("code_usage.confirm", fmt.Sprint(cuID), "used"); err != nil {
		return nil, err
	}
	if err := alerts.Reconcile(c, c.Tx, alerts.Change{
		Services:        []int64{serviceID},
		Vulnerabilities: []int64{a.vulnID},
		Builds:          []int64{a.buildID},
	}); err != nil {
		return nil, err
	}
	return loadCodeUsage(c, c.Tx, cuID)
}
