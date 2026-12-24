package intelligence

import (
	"context"
	"log"
	"slices"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/platform"
)

// Reparse reads the stored originals of one source again after the rules for
// them changed. The source keeps the position, so a stopped or failed job
// continues there. It makes no revisions and does not summarize, because what
// the publisher said is not new.
func Reparse(ctx context.Context, j *platform.Job) (any, error) {
	var n struct {
		Checked  int `json:"checked"`
		Changed  int `json:"changed"`
		Rejected int `json:"rejected"`
	}
	for {
		var checked, changed, rejected int
		done := false
		err := j.Write(ctx, func(tx pgx.Tx) error {
			// The same lock guards every change of intelligence.
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext('intelligence.store'))"); err != nil {
				return err
			}
			var kind string
			var after *int64
			if err := tx.QueryRow(ctx, "SELECT kind,reparse_after FROM source WHERE id=$1", j.SourceID).Scan(&kind, &after); err != nil {
				return err
			}
			if after == nil {
				done = true
				return nil
			}
			// Paging over all documents keeps to the primary key, however the
			// sources share the table.
			var last *int64
			if err := tx.QueryRow(ctx, "SELECT max(id) FROM (SELECT id FROM document WHERE id>$1 ORDER BY id LIMIT $2) p", *after, batchSize).Scan(&last); err != nil {
				return err
			}
			if last != nil {
				var err error
				if checked, changed, rejected, err = reparse(ctx, tx, *j.SourceID, kind, *after, *last); err != nil {
					return err
				}
			}
			done = last == nil
			_, err := tx.Exec(ctx, "UPDATE source SET reparse_after=$2 WHERE id=$1", j.SourceID, last)
			return err
		})
		if err != nil {
			return nil, err
		}
		n.Checked += checked
		n.Changed += changed
		n.Rejected += rejected
		if done {
			return n, nil
		}
	}
}

func reparse(ctx context.Context, tx pgx.Tx, source int64, kind string, after, last int64) (checked, changed, rejected int, err error) {
	type stored struct {
		Document, Revision int64
		Name               string
		Withdrawn          bool
		Raw                []byte
		Affected           []affected
	}
	rows, err := tx.Query(ctx, `SELECT d.id,r.id,d.external_id,r.withdrawn,r.raw,(SELECT coalesce(jsonb_agg(jsonb_build_object('key',a.package_key,'name',a.name,
  'release',a.release,'otherwise',a.otherwise,'conditional',a.conditional,'spans',a.spans) ORDER BY a.id),'[]') FROM affected_package a WHERE a.revision_id=r.id)
 FROM document d JOIN document_revision r ON r.id=d.revision_id WHERE d.id>$2 AND d.id<=$3 AND d.source_id=$1 ORDER BY d.id`, source, after, last)
	if err != nil {
		return 0, 0, 0, err
	}
	documents, err := pgx.CollectRows(rows, pgx.RowToStructByPos[stored])
	if err != nil {
		return 0, 0, 0, err
	}
	var touched []int64
	batch := &pgx.Batch{}
	for _, d := range documents {
		var r record
		if kind == "cve" {
			r, err = parseCVE(d.Raw)
		} else {
			r, err = parseOSV(d.Raw)
		}
		if err != nil {
			rejected++
			log.Printf("document %d cannot be read again", d.Document)
			continue
		}
		if slices.EqualFunc(d.Affected, r.Affected, affected.equal) {
			continue
		}
		touched = append(touched, d.Document)
		batch.Queue("DELETE FROM affected_package WHERE revision_id=$1", d.Revision)
		queueAffected(batch, d.Revision, r.Affected)
	}
	if len(touched) == 0 {
		return len(documents), 0, rejected, nil
	}
	if err = tx.SendBatch(ctx, batch).Close(); err != nil {
		return 0, 0, 0, err
	}
	rows, err = tx.Query(ctx, "SELECT DISTINCT vulnerability_id FROM document_vulnerability WHERE document_id=ANY($1) ORDER BY 1", touched)
	if err != nil {
		return 0, 0, 0, err
	}
	vulnerabilities, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return 0, 0, 0, err
	}
	// Lock in id order before changing anything, as matching does.
	if _, err = tx.Exec(ctx, "SELECT FROM vulnerability WHERE id=ANY($1) ORDER BY id FOR NO KEY UPDATE", vulnerabilities); err != nil {
		return 0, 0, 0, err
	}
	if _, err = tx.Exec(ctx, "UPDATE vulnerability SET version=version+1 WHERE id=ANY($1)", vulnerabilities); err != nil {
		return 0, 0, 0, err
	}
	_, err = platform.Enqueue(ctx, tx, platform.NewJob{Kind: "match", Payload: map[string]any{"vulnerabilities": vulnerabilities}})
	return len(documents), len(touched), rejected, err
}

func (a affected) equal(b affected) bool {
	return a.Key == b.Key && a.Name == b.Name && a.Release == b.Release && a.Otherwise == b.Otherwise && a.Conditional == b.Conditional &&
		slices.Equal(a.Spans, b.Spans)
}
