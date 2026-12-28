package inventory

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/alerts"
	"pointer/server/internal/identity"
	"pointer/server/internal/platform"
)

const (
	defaultSize = 20 << 20
	// The web server refuses anything above this before it reaches the API.
	maxSize   = 64 << 20
	formSpace = 64 << 10
)

// Limit reads the accepted file size in bytes from SBOM_MAX_BYTES.
func Limit() (int64, error) {
	raw := os.Getenv("SBOM_MAX_BYTES")
	if raw == "" {
		return defaultSize, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 1<<10 || n > maxSize-formSpace {
		return 0, errors.New("invalid SBOM_MAX_BYTES")
	}
	return n, nil
}

// Register adds the inventory endpoints. Every query starts from the services
// that the caller may see, and answers 404 outside of them.
func Register(m *http.ServeMux, auth *identity.Server, limit int64) {
	auth.Route(m, "POST", "services/{id}/sboms", "member", maxSize, func(c *identity.Call) (any, error) { return upload(c, limit) })
	auth.Route(m, "GET", "services/{id}/sboms", "member", 0, history)
	auth.Route(m, "GET", "sboms/{id}", "member", 0, inventory)
	auth.Route(m, "GET", "sboms/{id}/components", "member", 0, components)
	auth.Route(m, "GET", "sboms/{id}/components/{component}", "member", 0, occurrence)
	auth.Route(m, "GET", "sboms/{id}/dependencies", "member", 0, dependencies)
	auth.Route(m, "PUT", "builds/{id}/retirement", "member", 8<<10, retire)
}

var imageDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type form struct {
	file                               []byte
	build, version, digest, retirement string
	historical                         bool
}

func readForm(r *http.Request, limit int64) (*form, error) {
	parts, err := r.MultipartReader()
	if err != nil {
		return nil, identity.Invalid
	}
	in := &form{}
	seen := map[string]bool{}
	for {
		part, err := parts.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, formError(err)
		}
		name := part.FormName()
		if seen[name] {
			return nil, identity.Invalid
		}
		seen[name] = true
		if name == "file" {
			if in.file, err = readPart(part, limit); err != nil {
				return nil, err
			}
			continue
		}
		text, err := readPart(part, 1<<10)
		if err != nil {
			return nil, err
		}
		switch value := string(text); name {
		case "buildId":
			in.build = value
		case "version":
			in.version = value
		case "imageDigest":
			in.digest = value
		case "retirementEvidence":
			if in.retirement = strings.TrimSpace(value); !validEvidence(in.retirement) {
				return nil, identity.Invalid
			}
		case "historical":
			if in.historical, err = strconv.ParseBool(value); err != nil {
				return nil, identity.Invalid
			}
		default:
			return nil, identity.Invalid
		}
	}
	if len(in.file) == 0 || !identity.ValidName(in.build) || !identity.ValidName(in.version) ||
		in.digest != "" && !imageDigest.MatchString(in.digest) || in.retirement != "" && !in.historical {
		return nil, identity.Invalid
	}
	return in, nil
}

func readPart(part *multipart.Part, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(part, limit+1))
	if err != nil {
		return nil, formError(err)
	}
	if int64(len(data)) > limit {
		// Reading on lets the proxy finish sending before it gets the answer.
		if _, err = io.Copy(io.Discard, part); err != nil {
			return nil, formError(err)
		}
		return nil, errSize
	}
	return data, nil
}

func formError(err error) error {
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		return errSize
	}
	return identity.Invalid
}

func upload(c *identity.Call, limit int64) (any, error) {
	if err := c.Manage(); err != nil {
		return nil, err
	}
	in, err := readForm(c.Req, limit)
	if err != nil {
		return nil, err
	}
	d, err := parse(in.file)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(in.file)
	content, _ := json.Marshal([]any{digest[:], in.build, in.version, in.digest, in.historical, in.retirement})
	return c.Once("sbom.import", content, func() (int64, map[string]any, error) { return accept(c, in, d, digest[:]) })
}

func accept(c *identity.Call, in *form, d *document, digest []byte) (int64, map[string]any, error) {
	service := c.ID()
	if err := c.ActiveService(service); err != nil {
		return 0, nil, err
	}
	var build int64
	var version string
	var image *string
	// The no-op update locks an existing build until this import is recorded.
	err := c.Row(`INSERT INTO build(service_id,name,version,image_digest,historical) VALUES($1,$2,$3,nullif($4,''),$5)
 ON CONFLICT(service_id,name) DO UPDATE SET image_digest=coalesce(build.image_digest,excluded.image_digest) RETURNING id,version,image_digest`,
		service, in.build, in.version, in.digest, in.historical).Scan(&build, &version, &image)
	if err != nil {
		return 0, nil, err
	}
	if version != in.version || in.digest != "" && *image != in.digest {
		return 0, nil, identity.Problem{Status: 409, Code: "build_mismatch", Message: "此建置識別碼已登錄不同的版本或映像摘要。"}
	}
	tag, err := c.Tx.Exec(c, "UPDATE build SET historical=$2,row_version=row_version+1 WHERE id=$1 AND historical<>$2", build, in.historical)
	if err != nil {
		return 0, nil, err
	}
	relabelled := tag.RowsAffected() > 0
	if in.retirement != "" {
		// Evidence that comes with an old inventory applies before its risks are
		// judged. The build then never causes a warning.
		if err = stopped(c, build); err != nil {
			return 0, nil, err
		}
		tag, err := c.Tx.Exec(c, `UPDATE build SET row_version=row_version+1,retired_at=now(),retired_by=$2,retirement_evidence=$3 WHERE id=$1 AND retired_at IS NULL`,
			build, c.AccountID, in.retirement)
		if err != nil {
			return 0, nil, err
		}
		if tag.RowsAffected() > 0 {
			relabelled = true
			if _, err = c.Changed("build.retire", build); err != nil {
				return 0, nil, err
			}
		}
	}
	if relabelled {
		if err = alerts.Reconcile(c, c.Tx, alerts.Change{Services: []int64{service}, Builds: []int64{build}}); err != nil {
			return 0, nil, err
		}
	}
	var revision, job int64
	var number int
	var latest []byte
	var failed bool
	err = c.Row(`SELECT r.id,r.job_id,r.number,r.digest,r.ready_at IS NULL AND j.state='failed' FROM sbom_revision r JOIN job j ON j.id=r.job_id
 WHERE build_id=$1 ORDER BY number DESC LIMIT 1`, build).Scan(&revision, &job, &number, &latest, &failed)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, err
	}
	if err == nil && !failed && bytes.Equal(latest, digest) {
		return job, map[string]any{"sbomId": revision}, nil
	}
	if job, err = platform.Enqueue(c, c.Tx, platform.NewJob{Kind: "sbom.import", ServiceID: &service}); err != nil {
		return 0, nil, err
	}
	err = c.Row(`INSERT INTO sbom_revision(build_id,number,digest,spec_version,serial,raw,created_by,job_id)
 VALUES($1,$2,$3,$4,nullif($5,''),$6,$7,$8) RETURNING id`, build, number+1, digest, d.spec, d.serial, in.file, c.AccountID, job).Scan(&revision)
	if err != nil {
		return 0, nil, err
	}
	return job, map[string]any{"sbomId": revision}, c.Audit("sbom.import", fmt.Sprint(revision), "success")
}

// A revision without components is pending, or failed once its job gave up.
const revisionItem = `SELECT jsonb_build_object('id',r.id,'number',r.number,'specVersion',r.spec_version,'digest',encode(r.digest,'hex'),
 'state',CASE WHEN r.ready_at IS NOT NULL THEN 'ready' WHEN j.state='failed' THEN 'failed' ELSE 'pending' END,'errorCode',
 CASE WHEN r.ready_at IS NULL AND j.state='failed' THEN j.error_code END,'effective',coalesce(b.revision_id=r.id,false),
 'components',r.components,'coverage',r.coverage,
 'unlistedUnknown',(SELECT count(*) FROM assessment WHERE revision_id=r.id AND superseded_at IS NULL AND verdict='undetermined' AND reason='unlisted_version'),
 'createdAt',r.created_at,'createdBy',r.created_by,'jobId',r.job_id,
 'service',jsonb_build_object('id',s.id,'name',s.name),
 'build',jsonb_build_object('id',b.id,'name',b.name,'version',b.version,'imageDigest',b.image_digest,'historical',b.historical,
  'rowVersion',b.row_version,'retiredAt',b.retired_at,'retiredBy',b.retired_by,'retirementEvidence',b.retirement_evidence))
 FROM sbom_revision r JOIN build b ON b.id=r.build_id JOIN service s ON s.id=b.service_id LEFT JOIN job j ON j.id=r.job_id `

func history(c *identity.Call) (any, error) {
	if err := visible(c, "service", c.ID()); err != nil {
		return nil, err
	}
	// The current one is chosen as the overview does: the newest inventory of a
	// build that may still run.
	return c.Newest(`SELECT r.id FROM sbom_revision r JOIN build b ON b.id=r.build_id WHERE b.service_id=$1 AND (NOT $2::boolean OR r.id=(
  SELECT u.id FROM build x JOIN sbom_revision u ON u.id=x.revision_id WHERE x.service_id=$1 AND x.retired_at IS NULL AND NOT x.historical ORDER BY u.created_at DESC,u.id DESC LIMIT 1))`,
		revisionItem+"WHERE r.id=batch.id", c.ID(), c.Req.URL.Query().Get("current") == "true")
}

func inventory(c *identity.Call) (any, error) {
	if err := visible(c, "sbom", c.ID()); err != nil {
		return nil, err
	}
	var data json.RawMessage
	err := c.Row(revisionItem+"WHERE r.id=$1", c.ID()).Scan(&data)
	return data, err
}

var owners = map[string]string{
	"service": "$2",
	"sbom":    "(SELECT b.service_id FROM sbom_revision r JOIN build b ON b.id=r.build_id WHERE r.id=$2)",
	"build":   "(SELECT service_id FROM build WHERE id=$2)",
}

func visible(c *identity.Call, kind string, id int64) error {
	return c.Row("SELECT id FROM visible_services($1) WHERE id="+owners[kind], c.AccountID, id).Scan(new(int64))
}

const componentItem = `jsonb_build_object('id',c.id,'category',c.category,'kind',c.kind,'name',c.name,'version',c.version,
 'softwareId',c.software_id,'purl',c.purl,'identity',c.identity,'release',c.release,'matchVersion',c.match_version,'depth',c.depth)`

func components(c *identity.Call) (any, error) {
	if err := visible(c, "sbom", c.ID()); err != nil {
		return nil, err
	}
	q := c.Req.URL.Query()
	return c.Page("SELECT c.id,"+componentItem+` FROM component_occurrence c WHERE c.revision_id=$1 AND ($2='' OR c.category=$2)
 AND ($3='' OR strpos(lower(c.name||' '||coalesce(c.purl,'')),lower($3))>0)`, c.ID(), q.Get("category"), strings.TrimSpace(q.Get("q")))
}

// dependencies lists what one component brings in, or what the application
// itself does. Branches that lead to a hit come first.
func dependencies(c *identity.Call) (any, error) {
	if err := visible(c, "sbom", c.ID()); err != nil {
		return nil, err
	}
	q := c.Req.URL.Query()
	return c.Ordered(`WITH RECURSIVE leads AS (SELECT component_id AS id FROM assessment WHERE revision_id=$1 AND superseded_at IS NULL AND verdict IN ('confirmed','suspected')
  UNION SELECT e.parent_id FROM leads l JOIN dependency_edge e ON e.child_id=l.id),
 level AS (SELECT c.id,c.name,EXISTS(SELECT FROM leads WHERE id=c.id) AS leads FROM component_occurrence p JOIN dependency_edge e ON e.parent_id=p.id JOIN component_occurrence c ON c.id=e.child_id
  WHERE p.revision_id=$1 AND CASE WHEN $2='' THEN p.category='subject' ELSE p.id::text=$2 END)
 SELECT id,leads,row_number() OVER (ORDER BY leads DESC,lower(name) COLLATE "C",id) AS place FROM level WHERE leads OR $3=''`,
		`SELECT jsonb_build_object('id',c.id,'name',c.name,'version',c.version,'category',c.category,'leads',batch.leads,
  'children',(SELECT count(*) FROM dependency_edge WHERE parent_id=c.id),'risk',component_risk(c.id)) FROM component_occurrence c WHERE c.id=batch.id`,
		c.ID(), q.Get("parent"), q.Get("risk"))
}

// Path is the shortest chain from the described application to a component.
type step struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

func occurrence(c *identity.Call) (any, error) {
	if err := visible(c, "sbom", c.ID()); err != nil {
		return nil, err
	}
	id, err := strconv.ParseInt(c.Req.PathValue("component"), 10, 64)
	if err != nil {
		return nil, identity.Missing
	}
	var item map[string]any
	if err = c.Row("SELECT "+componentItem+" FROM component_occurrence c WHERE id=$1 AND revision_id=$2", id, c.ID()).Scan(&item); err != nil {
		return nil, err
	}
	paths, total, err := Paths(c, c.Tx, id)
	if err != nil {
		return nil, err
	}
	item["paths"], item["parents"] = paths, total
	return item, nil
}

const maxPaths = 20

// Paths returns one shortest path through each direct parent, nearest first,
// and the number of parents. A component that nothing links to has none.
func Paths(c *identity.Call, tx pgx.Tx, id int64) ([][]step, int, error) {
	var total int
	if err := tx.QueryRow(c, "SELECT count(*) FROM dependency_edge WHERE child_id=$1", id).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := tx.Query(c, `WITH RECURSIVE start AS (
  SELECT p.id,p.depth FROM dependency_edge e JOIN component_occurrence p ON p.id=e.parent_id
  WHERE e.child_id=$1 AND p.depth IS NOT NULL ORDER BY p.depth,p.id LIMIT $2
 ), up AS (
  SELECT id AS first,id,depth FROM start
  UNION ALL
  SELECT up.first,n.id,n.depth FROM up CROSS JOIN LATERAL (
   SELECT p.id,p.depth FROM dependency_edge e JOIN component_occurrence p ON p.id=e.parent_id
   WHERE e.child_id=up.id AND p.depth=up.depth-1 ORDER BY p.id LIMIT 1) n
 ) SELECT up.first,c.id,c.name,c.version FROM up JOIN component_occurrence c ON c.id=up.id
 JOIN start s ON s.id=up.first ORDER BY s.depth,up.first,up.depth`, id, maxPaths)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	paths := [][]step{}
	last := int64(0)
	for rows.Next() {
		var first int64
		var s step
		if err = rows.Scan(&first, &s.ID, &s.Name, &s.Version); err != nil {
			return nil, 0, err
		}
		if first != last {
			paths = append(paths, nil)
			last = first
		}
		paths[len(paths)-1] = append(paths[len(paths)-1], s)
	}
	return slices.Clip(paths), total, rows.Err()
}

// Retirement records why a build is known to have stopped running. Together
// with the historical label it exempts the build from alerts.
func retire(c *identity.Call) (any, error) {
	var service int64
	var allowed bool
	err := c.Row("SELECT id,can_deploy FROM visible_services($1) WHERE id="+owners["build"], c.AccountID, c.ID()).Scan(&service, &allowed)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, identity.Forbidden
	}
	var in struct {
		Version  int64
		Retired  *bool
		Evidence string
	}
	if err = c.Read(&in); err != nil {
		return nil, err
	}
	evidence := strings.TrimSpace(in.Evidence)
	if in.Retired == nil || *in.Retired != (evidence != "") || !validEvidence(evidence) {
		return nil, identity.Invalid
	}
	if *in.Retired {
		if err = stopped(c, c.ID()); err != nil {
			return nil, err
		}
	}
	action := "build.reopen"
	query := "UPDATE build SET row_version=row_version+1,retired_at=NULL,retired_by=NULL,retirement_evidence=NULL WHERE id=$1 AND row_version=$2"
	args := []any{c.ID(), in.Version}
	if *in.Retired {
		action = "build.retire"
		query = "UPDATE build SET row_version=row_version+1,retired_at=now(),retired_by=$3,retirement_evidence=$4 WHERE id=$1 AND row_version=$2"
		args = append(args, c.AccountID, evidence)
	}
	tag, err := c.Tx.Exec(c, query, args...)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, identity.Conflict
	}
	if err = alerts.Reconcile(c, c.Tx, alerts.Change{Services: []int64{service}, Builds: []int64{c.ID()}}); err != nil {
		return nil, err
	}
	return c.Changed(action, c.ID())
}

func validEvidence(text string) bool { return len(text) <= 1000 && !strings.ContainsRune(text, 0) }

// stopped refuses evidence of retirement while a deployment shows the build.
// The lock keeps a report from arriving between this check and the change.
func stopped(c *identity.Call, build int64) error {
	if err := c.Row("SELECT id FROM build WHERE id=$1 FOR NO KEY UPDATE", build).Scan(new(int64)); err != nil {
		return err
	}
	var running bool
	err := c.Row(`SELECT EXISTS(SELECT FROM build b JOIN environment e ON e.service_id=b.service_id
 JOIN deployed_version v ON v.environment_id=e.id AND v.build_name=b.name WHERE b.id=$1 AND v.status='running')`, build).Scan(&running)
	if err == nil && running {
		err = identity.Problem{Status: 409, Code: "still_deployed", Message: "部署紀錄顯示此建置仍在運行，請先更新部署紀錄。"}
	}
	return err
}
