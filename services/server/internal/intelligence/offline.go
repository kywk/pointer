package intelligence

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/bundle"
	"pointer/server/internal/identity"
	"pointer/server/internal/platform"
)

const (
	defaultBundle = 2 << 30
	partSize      = 4 << 20
)

// BundleLimit reads the accepted size of an uploaded bundle from BUNDLE_MAX_BYTES.
func BundleLimit() (int64, error) {
	raw := os.Getenv("BUNDLE_MAX_BYTES")
	if raw == "" {
		return defaultBundle, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 1<<10 || n > 2*defaultBundle {
		return 0, errors.New("invalid BUNDLE_MAX_BYTES")
	}
	return n, nil
}

// RegisterImports adds the way in for bundles. All members may see which
// intelligence is here. Limit bounds an uploaded file in bytes.
func RegisterImports(m *http.ServeMux, auth *identity.Server, limit int64) {
	auth.Route(m, "GET", "intelligence/imports", "member", 0, imports)
	auth.Route(m, "GET", "intelligence/imports/{id}", "member", 0, importDetail)
	auth.Upload(m, "intelligence/imports", "system", limit, 30*time.Minute, uploadBundle)
	auth.Route(m, "GET", "intelligence/signers", "admin", 0, signers)
	auth.Route(m, "POST", "intelligence/signers", "security", 4<<10, addSigner)
	auth.Route(m, "DELETE", "intelligence/signers/{id}", "security", 1<<10, revokeSigner)
}

// refusal is a permanent failure with the facts that a person needs to cure it.
type refusal struct {
	platform.Failure
	detail map[string]any
}

func (r refusal) Unwrap() error { return r.Failure }

func refuse(code string, detail map[string]any) error {
	return refusal{platform.Failure{Code: code, Permanent: true}, detail}
}

// uploadBundle stores the file for the worker, which may run elsewhere. Nothing
// in it is believed yet. The transaction starts only when all of it is here.
func uploadBundle(c *identity.Call) (any, error) {
	name := oneLine(c.Req.URL.Query().Get("name"), 160)
	file, err := os.CreateTemp("", "bundle")
	if err != nil {
		return nil, err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	sum := sha256.New()
	size, err := io.Copy(io.MultiWriter(file, sum), c.Req.Body)
	if err != nil {
		return nil, err
	}
	if name == "" || size == 0 {
		return nil, identity.Invalid
	}
	content := sum.Sum([]byte(name))
	return c.Transact(func(c *identity.Call) (any, error) { return storeBundle(c, file, name, size, content) })
}

func storeBundle(c *identity.Call, file *os.File, name string, size int64, content []byte) (any, error) {
	return c.Once("intelligence.import", content, func() (int64, map[string]any, error) {
		// A worker that gave up may have left the parts of an earlier file.
		if _, err := c.Tx.Exec(c, `DELETE FROM bundle_part p USING bundle_import i JOIN job j ON j.id=i.job_id
 WHERE i.id=p.import_id AND j.state NOT IN ('queued','running')`); err != nil {
			return 0, nil, err
		}
		job, err := platform.Enqueue(c, c.Tx, platform.NewJob{Kind: "bundle.import"})
		if err != nil {
			return 0, nil, err
		}
		var id int64
		if err = c.Row("INSERT INTO bundle_import(job_id,name,size,created_by) VALUES($1,$2,$3,$4) RETURNING id", job, name, size, c.AccountID).Scan(&id); err != nil {
			return 0, nil, err
		}
		if _, err = file.Seek(0, io.SeekStart); err != nil {
			return 0, nil, err
		}
		part := make([]byte, partSize)
		for number := 0; ; number++ {
			n, err := io.ReadFull(file, part)
			if n > 0 {
				if _, err := c.Tx.Exec(c, "INSERT INTO bundle_part(import_id,number,data) VALUES($1,$2,$3)", id, number, part[:n]); err != nil {
					return 0, nil, err
				}
			}
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				break
			} else if err != nil {
				return 0, nil, err
			}
		}
		return job, map[string]any{"importId": id}, c.Audit("intelligence.import", fmt.Sprint(id), "success")
	})
}

// Import checks an uploaded bundle completely and then stores all of it in one
// transaction. Until that commits, readers and matching see the former data.
func Import(ctx context.Context, j *platform.Job) (any, error) {
	var id int64
	if err := j.DB.QueryRow(ctx, "SELECT id FROM bundle_import WHERE job_id=$1", j.ID).Scan(&id); err != nil {
		return nil, err
	}
	result, err := importBundle(ctx, j, id)
	var failure platform.Failure
	if err != nil && (!errors.As(err, &failure) || !failure.Permanent) {
		return nil, err
	}
	detail := map[string]any{}
	var r refusal
	if errors.As(err, &r) {
		detail = r.detail
	}
	if stored := j.Write(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE bundle_import SET detail=$2 WHERE id=$1", id, detail); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "DELETE FROM bundle_part WHERE import_id=$1", id)
		return err
	}); stored != nil {
		return nil, stored
	}
	return result, err
}

func importBundle(ctx context.Context, j *platform.Job, id int64) (json.RawMessage, error) {
	// A worker that stopped right after the commit finds its work done.
	var done json.RawMessage
	if err := j.DB.QueryRow(ctx, "SELECT result FROM bundle_import WHERE id=$1", id).Scan(&done); err != nil || done != nil {
		return done, err
	}
	file, err := os.CreateTemp("", "bundle")
	if err != nil {
		return nil, platform.Failure{Code: "storage"}
	}
	defer os.Remove(file.Name())
	defer file.Close()
	var size int64
	for number := 0; ; number++ {
		var part []byte
		err := j.DB.QueryRow(ctx, "SELECT data FROM bundle_part WHERE import_id=$1 AND number=$2", id, number).Scan(&part)
		if errors.Is(err, pgx.ErrNoRows) {
			break
		}
		if err != nil {
			return nil, err
		}
		if _, err = file.Write(part); err != nil {
			return nil, platform.Failure{Code: "storage"}
		}
		size += int64(len(part))
	}
	var signer int64
	b, err := bundle.Open(file, size, func(fingerprint string) (ed25519.PublicKey, error) {
		var text string
		err := j.DB.QueryRow(ctx, "SELECT id,public_key FROM bundle_signer WHERE fingerprint=$1 AND revoked_at IS NULL", fingerprint).Scan(&signer, &text)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, refuse(bundle.ErrSigner.Code, map[string]any{"fingerprint": oneLine(fingerprint, 64)})
		}
		if err != nil {
			return nil, err
		}
		return bundle.ParsePublic([]byte(text))
	})
	if err != nil {
		return nil, err
	}
	// From here on, a refusal can say which version it is about.
	if err = j.Write(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE bundle_import SET signer_id=$2,manifest=$3,digest=$4 WHERE id=$1", id, signer, b.Manifest, b.Digest)
		return err
	}); err != nil {
		return nil, err
	}
	if err = b.Verify(ctx); err != nil {
		return nil, err
	}
	err = j.Write(ctx, func(tx pgx.Tx) error {
		// The same lock guards every change of intelligence.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext('intelligence.store'))"); err != nil {
			return err
		}
		repeats, err := follows(ctx, tx, b)
		if err != nil {
			return err
		}
		total := outcome{Repeated: repeats != nil}
		if repeats == nil {
			plans := &planner{next: 5000}
			for _, s := range b.Manifest.Sources {
				n, err := importSource(ctx, tx, j.ID, b, s, plans)
				if err != nil {
					return err
				}
				total.Added += n.Added
				total.Revised += n.Revised
				total.Unchanged += n.Unchanged
			}
		}
		return tx.QueryRow(ctx, "UPDATE bundle_import SET result=$2,repeats=$3,applied_at=CASE WHEN $3::bigint IS NULL THEN clock_timestamp() END WHERE id=$1 RETURNING result",
			id, total, repeats).Scan(&done)
	})
	return done, err
}

type outcome struct {
	Added     int  `json:"added"`
	Revised   int  `json:"revised"`
	Unchanged int  `json:"unchanged"`
	Repeated  bool `json:"repeated"`
}

// follows decides whether the bundle continues what is here. It returns the
// earlier import when this very bundle was applied before.
func follows(ctx context.Context, tx pgx.Tx, b *bundle.Reader) (repeats *int64, err error) {
	m := b.Manifest
	var id int64
	var digest []byte
	err = tx.QueryRow(ctx, "SELECT id,digest FROM bundle_import WHERE manifest->>'id'=$1 AND applied_at IS NOT NULL", m.ID).Scan(&id, &digest)
	if err == nil {
		if !bytes.Equal(digest, b.Digest) {
			return nil, refuse("bundle_conflict", map[string]any{"import": id})
		}
		return &id, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	var series string
	var version int64
	var created time.Time
	err = tx.QueryRow(ctx, `SELECT manifest->>'series',(manifest->>'version')::bigint,(manifest->>'createdAt')::timestamptz
 FROM bundle_import WHERE applied_at IS NOT NULL ORDER BY applied_at DESC,id DESC LIMIT 1`).Scan(&series, &version, &created)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	same := series == m.Series
	present := any(nil)
	if same {
		present = version
	}
	switch {
	case same && version >= m.Version, !same && series != "" && m.CreatedAt.Before(created):
		return nil, refuse("bundle_outdated", map[string]any{"present": version, "createdAt": created})
	case m.Base > 0 && (!same || version < m.Base):
		return nil, refuse("missing_base", map[string]any{"present": present, "base": m.Base})
	}
	return nil, nil
}

// planner renews the statistics whenever the import has doubled in size. Others
// cannot see the rows of an open transaction, so automatic analysis skips them,
// and plans made for nearly empty tables would stay in use to the end.
type planner struct{ rows, next int }

func (p *planner) stored(ctx context.Context, tx pgx.Tx, n int) error {
	if p.rows += n; p.rows < p.next {
		return nil
	}
	p.next = 2 * p.rows
	_, err := tx.Exec(ctx, "ANALYZE document,document_revision,vulnerability,vulnerability_alias,document_vulnerability,affected_package,score_revision")
	return err
}

// importSource stores the documents of one source as if it had been read here.
func importSource(ctx context.Context, tx pgx.Tx, job int64, b *bundle.Reader, s bundle.Source, plans *planner) (n tally, err error) {
	if !ValidSource(s) {
		return n, bundle.ErrFormat
	}
	var id int64
	var enabled bool
	var covered *time.Time
	var old, next position
	if json.Unmarshal(s.Position, &next) != nil {
		return n, bundle.ErrFormat
	}
	err = tx.QueryRow(ctx, "SELECT id,enabled,covered_to,position FROM source WHERE url=$1 AND kind=$2 ORDER BY id LIMIT 1 FOR UPDATE", s.URL, s.Kind).Scan(&id, &enabled, &covered, &old)
	if errors.Is(err, pgx.ErrNoRows) {
		// The signature proves the origin of the file, not the worth of a new
		// source. It starts at level C like any other.
		err = tx.QueryRow(ctx, `INSERT INTO source(name,kind,url,redirect_hosts,interval_minutes) VALUES($1,$2,$3,coalesce($4::text[],'{}'),60)
 ON CONFLICT (name) DO NOTHING RETURNING id`, s.Name, s.Kind, s.URL, s.RedirectHosts).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return n, refuse("source_name_taken", map[string]any{"source": s.Name})
		}
	}
	switch {
	case err != nil:
		return n, err
	case enabled:
		return n, refuse("source_online", map[string]any{"source": s.Name})
	case covered != nil && s.CoveredTo.Before(*covered):
		return n, refuse("source_outdated", map[string]any{"source": s.Name, "coveredTo": *covered})
	case b.Manifest.Base > 0 && covered != nil && !s.CoveredFrom.IsZero() && s.CoveredFrom.After(*covered):
		return n, refuse(errGap.Code, map[string]any{"source": s.Name, "coveredTo": covered.UTC()})
	}
	var run int64
	if err = tx.QueryRow(ctx, "INSERT INTO fetch_run(source_id,job_id) VALUES($1,$2) RETURNING id", id, job).Scan(&run); err != nil {
		return n, err
	}
	keep := func(records []record) error {
		part, err := store(ctx, tx, job, id, records)
		n.Added += part.Added
		n.Revised += part.Revised
		n.Unchanged += part.Unchanged
		if err != nil {
			return err
		}
		return plans.stored(ctx, tx, part.Added+part.Revised)
	}
	present := map[string]bool{}
	err = b.Each(s, 2*batchSize, func(documents []bundle.Document) error {
		records := make([]record, len(documents))
		for i, d := range documents {
			if records[i], err = restore(s.Kind, d); err != nil {
				return refuse(bundle.ErrFormat.Code, map[string]any{"source": s.Name, "document": oneLine(d.ID, 200)})
			}
			if s.Kind == "kev" {
				present[d.ID] = true
			}
		}
		return keep(records)
	})
	if err != nil {
		return n, err
	}
	if s.Kind == "kev" && b.Manifest.Base == 0 {
		// A full catalog from another collection does not name what was
		// withdrawn before that collection began.
		old, err := listed(ctx, tx, id)
		if err != nil {
			return n, err
		}
		if gone := missing(old, present, s.CoveredTo); len(gone) > 0 {
			if err = keep(gone); err != nil {
				return n, err
			}
		}
	}
	if _, err = tx.Exec(ctx, "UPDATE fetch_run SET state='succeeded',finished_at=clock_timestamp(),added=$2,revised=$3,unchanged=$4 WHERE id=$1", run, n.Added, n.Revised, n.Unchanged); err != nil {
		return n, err
	}
	// A collection that began after the gap opened does not close it.
	if next.Gap == nil && old.Gap != nil && (s.CoveredFrom.IsZero() || s.CoveredFrom.After(old.Gap.From)) {
		next.Gap = old.Gap
	}
	_, err = tx.Exec(ctx, `UPDATE source SET position=$2,covered_from=least(covered_from,$3),covered_to=greatest(covered_to,$4),collected_at=$5,
 imported_at=clock_timestamp(),last_attempt=clock_timestamp(),last_success=CASE WHEN $6 THEN last_success ELSE clock_timestamp() END,failures=0 WHERE id=$1`,
		id, next, optional(s.CoveredFrom), optional(s.CoveredTo), s.CollectedAt, next.Gap != nil)
	return n, err
}

// The covered date of a bundle is the one that all of its sources reach.
const importItem = `SELECT jsonb_build_object('id',i.id,'jobId',j.id,'name',i.name,'size',i.size,'state',j.state,'errorCode',CASE WHEN j.state='failed' THEN j.error_code END,
 'detail',i.detail,'createdBy',a.name,'createdAt',i.created_at,'finishedAt',j.finished_at,'appliedAt',i.applied_at,'repeats',i.repeats,'result',i.result,
 'signer',(SELECT name FROM bundle_signer WHERE id=i.signer_id),'bundle',CASE WHEN i.manifest IS NOT NULL THEN jsonb_build_object(
  'id',i.manifest->'id','series',i.manifest->'series','version',i.manifest->'version','base',i.manifest->'base','createdAt',i.manifest->'createdAt',
  'coveredTo',(SELECT min((s->>'coveredTo')::timestamptz) FROM jsonb_array_elements(i.manifest->'sources') s),
  'documents',(SELECT sum((s->>'documents')::int) FROM jsonb_array_elements(i.manifest->'sources') s),
  'sources',(SELECT jsonb_agg(jsonb_build_object('name',s->'name','kind',s->'kind','url',s->'url','coveredFrom',s->'coveredFrom','coveredTo',s->'coveredTo',
   'collectedAt',s->'collectedAt','documents',s->'documents') ORDER BY n) FROM jsonb_array_elements(i.manifest->'sources') WITH ORDINALITY x(s,n))) END)
 FROM bundle_import i JOIN job j ON j.id=i.job_id JOIN account a ON a.id=i.created_by WHERE i.id=`

func imports(c *identity.Call) (any, error) {
	return c.Newest("SELECT id FROM bundle_import WHERE $1='' OR applied_at IS NOT NULL", importItem+"batch.id", c.Req.URL.Query().Get("applied"))
}

func importDetail(c *identity.Call) (any, error) {
	var data json.RawMessage
	err := c.Row(importItem+"$1", c.ID()).Scan(&data)
	return data, err
}

func signers(c *identity.Call) (any, error) {
	return c.Newest("SELECT id FROM bundle_signer", `SELECT jsonb_build_object('id',s.id,'name',s.name,'fingerprint',s.fingerprint,'addedBy',a.name,'addedAt',s.added_at,'revokedAt',s.revoked_at)
 FROM bundle_signer s JOIN account a ON a.id=s.added_by WHERE s.id=batch.id`)
}

func addSigner(c *identity.Call) (any, error) {
	var in struct{ Name, PublicKey string }
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	key, err := bundle.ParsePublic([]byte(in.PublicKey))
	if err != nil || !identity.ValidName(in.Name) {
		return nil, identity.Invalid
	}
	text, err := bundle.PublicPEM(key)
	if err != nil {
		return nil, err
	}
	var id int64
	if err = c.Row("INSERT INTO bundle_signer(name,fingerprint,public_key,added_by) VALUES($1,$2,$3,$4) RETURNING id", in.Name, bundle.Fingerprint(key), string(text), c.AccountID).Scan(&id); err != nil {
		return nil, err
	}
	return c.Changed("bundle.signer.add", id)
}

// Revoking a signer stops further bundles. What it signed before stays.
func revokeSigner(c *identity.Call) (any, error) {
	tag, err := c.Tx.Exec(c, "UPDATE bundle_signer SET revoked_at=now(),revoked_by=$2 WHERE id=$1 AND revoked_at IS NULL", c.ID(), c.AccountID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, identity.Missing
	}
	return c.Changed("bundle.signer.revoke", c.ID())
}
