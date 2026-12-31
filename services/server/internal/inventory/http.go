package inventory

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/alerts"
	"pointer/server/internal/artifact"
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
	auth.PreparedUpload(m, "services/{id}/sboms", "member", maxSize,
		func(c *identity.Call) (any, error) { return nil, c.Manage() },
		func(r *http.Request) (identity.Action, error) { return upload(r, limit) })
	auth.Route(m, "GET", "services/{id}/sboms/ingest/jobs/{jobId}", "ingest", 0, ingestJob)
	auth.PreparedUpload(m, "services/{id}/sboms/ingest", "ingest", maxSize,
		func(c *identity.Call) (any, error) { return c.CheckIngest("sbom:ingest") },
		func(r *http.Request) (identity.Action, error) { return ingest(r, limit) })
	auth.Route(m, "GET", "services/{id}/sboms", "member", 0, history)
	auth.Route(m, "GET", "sboms/{id}", "member", 0, inventory)
	auth.Route(m, "GET", "sboms/{id}/components", "member", 0, components)
	auth.Route(m, "GET", "sboms/{id}/components/{component}", "member", 0, occurrence)
	auth.Route(m, "GET", "sboms/{id}/dependencies", "member", 0, dependencies)
	auth.Route(m, "PUT", "builds/{id}/retirement", "member", 8<<10, retire)
}

var commitSHA = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

type form struct {
	artifactType, artifactDigest                             string
	file                                                     []byte
	build, version, digest, retirement                       string
	repoURL, commitSHA, branch, sourceProvider, ingestSource string
	historical                                               bool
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
		case "artifactType":
			in.artifactType = value
		case "artifactDigest":
			in.artifactDigest = value
		case "imageDigest":
			in.digest = value
		case "repoUrl":
			in.repoURL = value
		case "commitSha":
			in.commitSHA = value
		case "branch":
			in.branch = value
		case "sourceProvider":
			in.sourceProvider = value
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
	if len(in.file) == 0 || in.retirement != "" && !in.historical {
		return nil, identity.Invalid
	}
	if err = normalizeForm(in, "", false); err != nil {
		return nil, err
	}
	return in, nil
}

func readIngestForm(r *http.Request, limit int64) (*form, error) {
	parts, err := r.MultipartReader()
	if err != nil {
		return nil, identity.Invalid
	}
	in := &form{}
	seen := map[string]bool{}
	var buildVersion string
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
		case "buildVersion":
			buildVersion = value
		case "artifactType":
			in.artifactType = value
		case "artifactDigest":
			in.artifactDigest = value
		case "imageDigest":
			in.digest = value
		case "repoUrl":
			in.repoURL = value
		case "commitSha":
			in.commitSHA = value
		case "branch":
			in.branch = value
		case "sourceProvider":
			in.sourceProvider = value
		case "ingestSource":
			in.ingestSource = value
		case "historical":
			if in.historical, err = strconv.ParseBool(value); err != nil {
				return nil, identity.Invalid
			}
		default:
			return nil, identity.Invalid
		}
	}
	if len(in.file) == 0 {
		return nil, identity.Invalid
	}
	if seen["version"] && seen["buildVersion"] && in.version != buildVersion {
		return nil, identity.Invalid
	}
	if !seen["version"] && seen["buildVersion"] {
		in.version = buildVersion
	}
	return in, nil
}

func parseRepoURL(raw string) (string, bool) {
	if len(raw) < 1 || len(raw) > 500 {
		return "", false
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return "", false
		}
	}
	if strings.ContainsAny(raw, "?#") {
		return "", false
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return "", false
		}
		host := strings.ToLower(u.Hostname())
		if host == "" || strings.Trim(u.Path, "/") == "" {
			return "", false
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https":
			if u.User != nil {
				return "", false
			}
			return host, true
		case "ssh":
			if u.User != nil {
				if u.User.Username() == "" {
					return "", false
				}
				if _, hasPass := u.User.Password(); hasPass {
					return "", false
				}
			}
			return host, true
		default:
			return "", false
		}
	}
	user, rest, ok := strings.Cut(raw, "@")
	if !ok || user == "" || strings.ContainsAny(user, ":/") {
		return "", false
	}
	host, path, ok := strings.Cut(rest, ":")
	if !ok || host == "" || path == "" || strings.ContainsAny(host, "/@:") || strings.Trim(path, "/") == "" {
		return "", false
	}
	return strings.ToLower(host), true
}

func inferSourceProvider(host string) string {
	switch {
	case host == "github.com":
		return "github"
	case strings.Contains(host, "gitlab"):
		return "gitlab"
	case strings.Contains(host, "gitea"):
		return "gitea"
	case host == "bitbucket.org":
		return "bitbucket"
	case host == "dev.azure.com" || host == "visualstudio.com" || strings.HasSuffix(host, ".visualstudio.com"):
		return "azure_devops"
	default:
		return ""
	}
}

func normalizeForm(in *form, userAgent string, isIngest bool) error {
	var ok bool
	in.artifactType, in.artifactDigest, ok = artifact.Normalize(in.digest, in.artifactType, in.artifactDigest)
	if in.artifactType == "image" {
		in.digest = in.artifactDigest
	}
	if !ok || !identity.ValidName(in.build) || !identity.ValidName(in.version) {
		return identity.Invalid
	}
	in.commitSHA = strings.ToLower(strings.TrimSpace(in.commitSHA))
	if in.commitSHA != "" && !commitSHA.MatchString(in.commitSHA) {
		return identity.Invalid
	}
	in.branch = strings.TrimSpace(in.branch)
	if in.branch != "" && (len(in.branch) > 255 || strings.ContainsAny(in.branch, "\x00\r\n\t")) {
		return identity.Invalid
	}
	in.repoURL = strings.TrimSpace(in.repoURL)
	repoHost := ""
	if in.repoURL != "" {
		var ok bool
		repoHost, ok = parseRepoURL(in.repoURL)
		if !ok {
			return identity.Invalid
		}
	}
	in.sourceProvider = strings.ToLower(strings.TrimSpace(in.sourceProvider))
	if in.sourceProvider != "" {
		if !slices.Contains([]string{"github", "gitlab", "gitea", "bitbucket", "azure_devops", "other"}, in.sourceProvider) {
			return identity.Invalid
		}
	} else if repoHost != "" {
		in.sourceProvider = inferSourceProvider(repoHost)
	}
	if !isIngest {
		in.ingestSource = "manual"
		return nil
	}
	in.ingestSource = strings.ToLower(strings.TrimSpace(in.ingestSource))
	if in.ingestSource == "" {
		if strings.Contains(strings.ToLower(userAgent), "husky") {
			in.ingestSource = "husky"
		} else {
			in.ingestSource = "ci"
		}
	} else if in.ingestSource != "husky" && in.ingestSource != "ci" {
		return identity.Invalid
	}
	return nil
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

// Preserve the V28 idempotency payload for images and unknown artifacts.
func (in *form) artifactKey() any {
	if in.artifactType == "" || in.artifactType == "image" {
		return in.digest
	}
	return [2]string{in.artifactType, in.artifactDigest}
}

func upload(r *http.Request, limit int64) (identity.Action, error) {
	in, err := readForm(r, limit)
	if err != nil {
		return nil, err
	}
	d, err := parse(in.file)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(in.file)
	content, _ := json.Marshal([]any{digest[:], in.build, in.version, in.artifactKey(), in.historical, in.retirement, in.repoURL, in.commitSHA, in.branch, in.sourceProvider})
	return func(c *identity.Call) (any, error) {
		if err := c.Manage(); err != nil {
			return nil, err
		}
		return c.Once("sbom.import", content, func() (int64, map[string]any, error) { return accept(c, in, d, digest[:], nil) })
	}, nil
}

// Import commits the revision before the worker acknowledges the job.
// A queued retry is still processing. Matching has its own independent jobs.
const importStatus = `CASE WHEN r.ready_at IS NOT NULL THEN 'completed'
 WHEN j.state='failed' THEN 'failed'
 WHEN j.state='queued' AND j.attempts=0 THEN 'accepted'
 WHEN j.id IS NOT NULL THEN 'processing' END`

func ingestJob(c *identity.Call) (any, error) {
	tokenID, denied, err := c.AuthorizeIngest("sbom:ingest")
	if err != nil || denied != nil {
		if denied == identity.Forbidden {
			return identity.Missing, err
		}
		return denied, err
	}
	id, err := strconv.ParseInt(c.Req.PathValue("jobId"), 10, 64)
	if err != nil || id < 1 {
		return nil, identity.Missing
	}
	var data json.RawMessage
	err = c.Row(`SELECT jsonb_strip_nulls(jsonb_build_object('jobId',j.id,'status',`+importStatus+`,
 'errorCode',CASE WHEN r.ready_at IS NULL AND j.state='failed' THEN
 CASE WHEN j.error_code IN ('sbom_format','sbom_version','sbom_structure','sbom_reference','sbom_too_large')
 THEN j.error_code ELSE 'internal' END END))
 FROM job j JOIN sbom_revision r ON r.job_id=j.id JOIN build b ON b.id=r.build_id
 WHERE j.id=$1 AND j.kind='sbom.import' AND j.service_id=$2 AND b.service_id=$2 AND r.ingest_token_id=$3`,
		id, c.ID(), tokenID).Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return c.MissingIngestJob()
	}
	return data, err
}

func ingest(r *http.Request, limit int64) (identity.Action, error) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return nil, identity.Invalid
	}
	var in *form
	switch mediaType {
	case "application/json", "application/vnd.cyclonedx+json":
		capLimit := min(maxSize, limit+formSpace)
		raw, err := io.ReadAll(io.LimitReader(r.Body, capLimit+1))
		if err != nil {
			return nil, formError(err)
		}
		if int64(len(raw)) > capLimit {
			return nil, errSize
		}
		var top map[string]json.RawMessage
		dec := json.NewDecoder(bytes.NewReader(raw))
		if dec.Decode(&top) != nil || top == nil {
			return nil, identity.Invalid
		}
		if _, err := dec.Token(); err != io.EOF {
			return nil, identity.Invalid
		}
		_, hasSbom := top["sbom"]
		_, hasBomFormat := top["bomFormat"]
		in = &form{}
		if hasBomFormat && !hasSbom {
			if int64(len(raw)) > limit {
				return nil, errSize
			}
			in.file = raw
		} else {
			var env struct {
				BuildID        string          `json:"buildId"`
				Version        *string         `json:"version"`
				BuildVersion   *string         `json:"buildVersion"`
				ArtifactType   string          `json:"artifactType"`
				ArtifactDigest string          `json:"artifactDigest"`
				ImageDigest    string          `json:"imageDigest"`
				RepoURL        string          `json:"repoUrl"`
				CommitSHA      string          `json:"commitSha"`
				Branch         string          `json:"branch"`
				SourceProvider string          `json:"sourceProvider"`
				IngestSource   string          `json:"ingestSource"`
				Historical     bool            `json:"historical"`
				SBOM           json.RawMessage `json:"sbom"`
			}
			envDec := json.NewDecoder(bytes.NewReader(raw))
			envDec.DisallowUnknownFields()
			if envDec.Decode(&env) != nil {
				return nil, identity.Invalid
			}
			if _, err := envDec.Token(); err != io.EOF {
				return nil, identity.Invalid
			}
			sbomBytes := bytes.TrimSpace(env.SBOM)
			if len(sbomBytes) == 0 || bytes.Equal(sbomBytes, []byte("null")) || sbomBytes[0] != '{' {
				return nil, identity.Invalid
			}
			if int64(len(sbomBytes)) > limit {
				return nil, errSize
			}
			if env.Version != nil && env.BuildVersion != nil && *env.Version != *env.BuildVersion {
				return nil, identity.Invalid
			}
			version := ""
			if env.Version != nil {
				version = *env.Version
			} else if env.BuildVersion != nil {
				version = *env.BuildVersion
			}
			in.file = sbomBytes
			in.build = env.BuildID
			in.version = version
			in.digest = env.ImageDigest
			in.artifactType, in.artifactDigest = env.ArtifactType, env.ArtifactDigest
			in.repoURL = env.RepoURL
			in.commitSHA = env.CommitSHA
			in.branch = env.Branch
			in.sourceProvider = env.SourceProvider
			in.ingestSource = env.IngestSource
			in.historical = env.Historical
		}
	case "multipart/form-data":
		in, err = readIngestForm(r, limit)
		if err != nil {
			return nil, err
		}
	default:
		return nil, identity.Invalid
	}
	d, err := parse(in.file)
	if err != nil {
		return nil, err
	}
	in.build = cmp.Or(in.build, d.meta.buildID)
	in.version = cmp.Or(in.version, d.meta.version)
	in.digest = cmp.Or(in.digest, d.meta.imageDigest)
	in.repoURL = cmp.Or(strings.TrimSpace(in.repoURL), d.meta.repoURL)
	in.commitSHA = cmp.Or(strings.TrimSpace(in.commitSHA), d.meta.commitSHA)
	in.branch = cmp.Or(strings.TrimSpace(in.branch), d.meta.branch)
	in.sourceProvider = cmp.Or(strings.TrimSpace(in.sourceProvider), d.meta.sourceProvider)
	if err = normalizeForm(in, r.Header.Get("User-Agent"), true); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(in.file)
	var content []byte
	if r.Header.Get("Idempotency-Key") != "" {
		content, _ = json.Marshal([]any{digest[:], in.build, in.version, in.artifactKey(), in.historical, in.repoURL, in.commitSHA, in.branch, in.sourceProvider, in.ingestSource})
	}
	return func(c *identity.Call) (any, error) {
		tokenID, denied, err := c.AuthorizeIngest("sbom:ingest")
		if err != nil || denied != nil {
			return denied, err
		}
		store := func() (int64, map[string]any, error) { return accept(c, in, d, digest[:], &tokenID) }
		if content != nil {
			return c.Once("sbom.ingest", content, store)
		}
		job, body, err := store()
		if err != nil {
			return nil, err
		}
		return c.Accepted(job, body)
	}, nil
}

func accept(c *identity.Call, in *form, d *document, digest []byte, tokenID *int64) (int64, map[string]any, error) {
	service := c.ID()
	if err := c.ActiveService(service); err != nil {
		return 0, nil, err
	}
	var build int64
	reassess := false
	err := c.Row(`INSERT INTO build(service_id,name,version,image_digest,historical,repo_url,commit_sha,branch,source_provider,ingest_source,artifact_type,artifact_digest)
 VALUES($1,$2,$3,nullif($4,''),$5,nullif($6,''),nullif($7,''),nullif($8,''),nullif($9,''),$10,nullif($11,''),nullif($12,''))
 ON CONFLICT(service_id,name) DO NOTHING RETURNING id`,
		service, in.build, in.version, in.digest, in.historical, in.repoURL, in.commitSHA, in.branch, in.sourceProvider, in.ingestSource, in.artifactType, in.artifactDigest).Scan(&build)
	if errors.Is(err, pgx.ErrNoRows) {
		var version string
		var kind, digestValue, repoURL, commitSHA, branch, sourceProvider *string
		var historical bool
		err = c.Row(`SELECT id,version,artifact_type,artifact_digest,repo_url,commit_sha,branch,source_provider,historical
 FROM build WHERE service_id=$1 AND name=$2 FOR NO KEY UPDATE`, service, in.build).
			Scan(&build, &version, &kind, &digestValue, &repoURL, &commitSHA, &branch, &sourceProvider, &historical)
		if err != nil {
			return 0, nil, err
		}
		if version != in.version ||
			kind != nil && in.artifactType != "" && (*kind != in.artifactType || *digestValue != in.artifactDigest) ||
			repoURL != nil && in.repoURL != "" && *repoURL != in.repoURL ||
			commitSHA != nil && in.commitSHA != "" && *commitSHA != in.commitSHA ||
			branch != nil && in.branch != "" && *branch != in.branch {
			return 0, nil, identity.Problem{Status: 409, Code: "build_mismatch", Message: "此建置識別碼已登錄不同的版本、產物或原始碼座標。"}
		}
		backfill := kind == nil && in.artifactType != "" ||
			repoURL == nil && in.repoURL != "" ||
			commitSHA == nil && in.commitSHA != "" ||
			branch == nil && in.branch != "" ||
			sourceProvider == nil && in.sourceProvider != ""
		if backfill || historical != in.historical {
			if _, err = c.Tx.Exec(c, `UPDATE build SET image_digest=coalesce(image_digest,nullif($2,'')),
 repo_url=coalesce(repo_url,nullif($3,'')), commit_sha=coalesce(commit_sha,nullif($4,'')),
 branch=coalesce(branch,nullif($5,'')), source_provider=coalesce(source_provider,nullif($6,'')),
 artifact_type=coalesce(artifact_type,nullif($8,'')), artifact_digest=coalesce(artifact_digest,nullif($9,'')),
 historical=$7, row_version=row_version+1 WHERE id=$1`,
				build, in.digest, in.repoURL, in.commitSHA, in.branch, in.sourceProvider, in.historical, in.artifactType, in.artifactDigest); err != nil {
				return 0, nil, err
			}
			reassess = true
		}
	} else if err != nil {
		return 0, nil, err
	}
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
			reassess = true
			if _, err = c.Changed("build.retire", build); err != nil {
				return 0, nil, err
			}
		}
	}
	if reassess {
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
	result := map[string]any{"sbomId": revision}
	if tokenID != nil {
		result["buildId"] = build
		result["buildName"] = in.build
	}
	if err == nil && !failed && bytes.Equal(latest, digest) {
		return job, result, nil
	}
	if job, err = platform.Enqueue(c, c.Tx, platform.NewJob{Kind: "sbom.import", ServiceID: &service}); err != nil {
		return 0, nil, err
	}
	var createdBy *int64
	action := "sbom.import"
	if tokenID != nil {
		action = "sbom.ingest"
	} else {
		createdBy = &c.AccountID
	}
	err = c.Row(`INSERT INTO sbom_revision(build_id,number,digest,spec_version,serial,raw,created_by,ingest_token_id,job_id)
 VALUES($1,$2,$3,$4,nullif($5,''),$6,$7,$8,$9) RETURNING id`, build, number+1, digest, d.spec, d.serial, in.file, createdBy, tokenID, job).Scan(&revision)
	if err != nil {
		return 0, nil, err
	}
	result["sbomId"] = revision
	return job, result, c.Audit(action, fmt.Sprint(revision), "success")
}

// A revision without components is pending, or failed once its job gave up.
const revisionItem = `SELECT jsonb_build_object('id',r.id,'number',r.number,'specVersion',r.spec_version,'digest',encode(r.digest,'hex'),
 'state',CASE WHEN r.ready_at IS NOT NULL THEN 'ready' WHEN j.state='failed' THEN 'failed' ELSE 'pending' END,'errorCode',
 CASE WHEN r.ready_at IS NULL AND j.state='failed' THEN j.error_code END,'effective',coalesce(b.revision_id=r.id,false),
 'components',r.components,'coverage',r.coverage,
 'unlistedUnknown',(SELECT count(*) FROM assessment WHERE revision_id=r.id AND superseded_at IS NULL AND verdict='undetermined' AND reason='unlisted_version'),
 'createdAt',r.created_at,'createdBy',r.created_by,'ingestTokenId',r.ingest_token_id,'jobId',r.job_id,'jobStatus',` + importStatus + `,
 'service',jsonb_build_object('id',s.id,'name',s.name),
 'build',jsonb_build_object('id',b.id,'name',b.name,'version',b.version,'imageDigest',b.image_digest,'artifactType',b.artifact_type,'artifactDigest',b.artifact_digest,'historical',b.historical,
  'rowVersion',b.row_version,'retiredAt',b.retired_at,'retiredBy',b.retired_by,'retirementEvidence',b.retirement_evidence,
  'repoUrl',b.repo_url,'commitSha',b.commit_sha,'branch',b.branch,'sourceProvider',b.source_provider,'ingestSource',b.ingest_source))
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
