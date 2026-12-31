package inventory

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/alerts"
	"pointer/server/internal/identity"
	"pointer/server/internal/platform"
)

// Import turns an accepted file into components. The build switches to the new
// revision in the same transaction, so readers see all of it or none.
func Import(ctx context.Context, job *platform.Job) (any, error) {
	var revision, service int64
	var raw []byte
	err := job.DB.QueryRow(ctx, `SELECT r.id,b.service_id,r.raw FROM sbom_revision r JOIN build b ON b.id=r.build_id
 WHERE r.job_id=$1`, job.ID).Scan(&revision, &service, &raw)
	if err != nil {
		return nil, err
	}
	d, err := parse(raw)
	var problem identity.Problem
	if errors.As(err, &problem) {
		return nil, platform.Failure{Code: problem.Code, Permanent: true}
	}
	err = job.Write(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE sbom_revision SET ready_at=now(),components=$2,coverage=$3 WHERE id=$1 AND ready_at IS NULL",
			revision, len(d.components), d.coverage)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		if err = store(ctx, tx, revision, d); err != nil {
			return err
		}
		// Serialize switching the live inventory with verification and deployment.
		if _, err = tx.Exec(ctx, "SELECT FROM service WHERE id=$1 FOR NO KEY UPDATE", service); err != nil {
			return err
		}
		// An older file that finishes late stays in the history only.
		if tag, err = tx.Exec(ctx, `UPDATE build b SET revision_id=r.id FROM sbom_revision r WHERE r.id=$1 AND b.id=r.build_id
 AND r.number>coalesce((SELECT number FROM sbom_revision WHERE id=b.revision_id),0)`, revision); err != nil {
			return err
		}
		if tag.RowsAffected() != 0 {
			// Do not leave a previous proof valid if comparison fails or stalls.
			var pending bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM alert_remediation r
 JOIN alert a ON a.id=r.alert_id JOIN deployed_version d ON d.environment_id=a.environment_id
 JOIN build b ON b.service_id=a.service_id AND b.name=d.build_name
 WHERE a.service_id=$1 AND a.closed_at IS NULL AND r.invalidated_at IS NULL AND b.revision_id=$2)`, service, revision).Scan(&pending); err != nil {
				return err
			}
			if pending {
				if err = alerts.Reconcile(ctx, tx, alerts.Change{Services: []int64{service}}); err != nil {
					return err
				}
			}
		}
		_, err = platform.Enqueue(ctx, tx, platform.NewJob{Kind: "match", ServiceID: &service,
			Payload: map[string]int64{"revision": revision}})
		return err
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"sbomId": revision, "components": len(d.components), "dependencies": len(d.edges), "coverage": d.coverage}, nil
}

func store(ctx context.Context, tx pgx.Tx, revision int64, d *document) error {
	rows, err := tx.Query(ctx, "SELECT nextval(pg_get_serial_sequence('component_occurrence','id')) FROM generate_series(1,$1)", len(d.components))
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	optional := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	software, err := catalog(ctx, tx, d.components)
	if err != nil {
		return err
	}
	_, err = tx.CopyFrom(ctx, pgx.Identifier{"component_occurrence"},
		[]string{"id", "revision_id", "category", "kind", "name", "version", "purl", "identity", "package_key", "product_key", "release", "match_version", "depth", "software_id"},
		pgx.CopyFromSlice(len(ids), func(i int) ([]any, error) {
			c := &d.components[i]
			var depth *int
			if c.depth >= 0 {
				depth = &c.depth
			}
			return []any{ids[i], revision, c.category, c.kind, c.name, c.version, optional(c.purl), c.identity,
				optional(c.packageKey), optional(c.productKey), c.release, c.matchVersion, depth, software[c.identity]}, nil
		}))
	if err != nil {
		return err
	}
	_, err = tx.CopyFrom(ctx, pgx.Identifier{"dependency_edge"}, []string{"parent_id", "child_id"},
		pgx.CopyFromSlice(len(d.edges), func(i int) ([]any, error) {
			return []any{ids[d.edges[i][0]], ids[d.edges[i][1]]}, nil
		}))
	return err
}

// catalog finds or adds the software that the components are versions of.
// Everybody adds in the same order, so parallel imports only wait.
func catalog(ctx context.Context, tx pgx.Tx, components []component) (map[string]int64, error) {
	var identities, names []string
	for _, c := range components {
		identities, names = append(identities, c.identity), append(names, c.name)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO software(identity,name) SELECT DISTINCT ON (identity) identity,name FROM unnest($1::text[],$2::text[]) c(identity,name)
 WHERE NOT EXISTS(SELECT FROM software WHERE identity=c.identity) ORDER BY identity ON CONFLICT DO NOTHING`, identities, names); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, "SELECT identity,id FROM software WHERE identity=ANY($1)", identities)
	if err != nil {
		return nil, err
	}
	ids := map[string]int64{}
	var identity string
	var id int64
	_, err = pgx.ForEachRow(rows, []any{&identity, &id}, func() error { ids[identity] = id; return nil })
	return ids, err
}
