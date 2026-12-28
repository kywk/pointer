package reachability

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/identity"
	"pointer/server/internal/inventory"
)

// normalizeRepoURL canonicalizes git repository URLs so cache keys stay stable
// across trailing slashes, ".git" suffixes, and scheme/host case differences.
func normalizeRepoURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			u.Scheme = strings.ToLower(u.Scheme)
			u.Host = strings.ToLower(u.Host)
			p := strings.TrimRight(u.Path, "/")
			if strings.HasSuffix(strings.ToLower(p), ".git") && len(p) > 4 {
				p = p[:len(p)-4]
			}
			u.Path = p
			u.RawQuery = ""
			u.Fragment = ""
			return u.String()
		}
	}
	if user, rest, ok := strings.Cut(s, "@"); ok {
		if host, path, ok := strings.Cut(rest, ":"); ok {
			p := strings.TrimRight(path, "/")
			if strings.HasSuffix(strings.ToLower(p), ".git") && len(p) > 4 {
				p = p[:len(p)-4]
			}
			return user + "@" + strings.ToLower(host) + ":" + p
		}
	}
	return strings.TrimRight(s, "/")
}

func packageCoord(purl, pkgKey, prodKey, identity, version string) string {
	base := cmp.Or(purl, pkgKey, prodKey, identity)
	if version != "" {
		return base + "@" + version
	}
	return base
}

type surfaceRef struct {
	ID         *int64
	Revision   int
	PackageKey string
}

func resolveSurface(ctx context.Context, tx pgx.Tx, vulnID int64, pkgKey, prodKey string) (surfaceRef, error) {
	keys := []string{""}
	if pkgKey != "" {
		keys = append(keys, pkgKey)
	}
	if prodKey != "" && prodKey != pkgKey {
		keys = append(keys, prodKey)
	}
	var id int64
	var rev int
	var matchedKey string
	err := tx.QueryRow(ctx, `SELECT id,revision,package_key
 FROM vulnerable_surface
 WHERE vulnerability_id=$1 AND package_key=ANY($2)
 ORDER BY CASE WHEN package_key=$3 AND $3<>'' THEN 1 WHEN package_key=$4 AND $4<>'' THEN 2 ELSE 3 END, revision DESC
 LIMIT 1`, vulnID, keys, pkgKey, prodKey).Scan(&id, &rev, &matchedKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return surfaceRef{PackageKey: cmp.Or(pkgKey, prodKey)}, nil
	}
	if err != nil {
		return surfaceRef{}, err
	}
	return surfaceRef{ID: &id, Revision: rev, PackageKey: cmp.Or(matchedKey, pkgKey, prodKey)}, nil
}

func computeCacheKey(ctx context.Context, tx pgx.Tx, serviceID, vulnID, componentID int64, pkgCoord string, surfaceRev int, repoURL, commitSHA string) ([]byte, error) {
	paths, _, err := inventory.Paths(&identity.Call{Context: ctx}, tx, componentID)
	if err != nil {
		return nil, err
	}
	stepIDs := make([]int64, 0, len(paths))
	seenIDs := make(map[int64]bool, len(paths))
	for _, p := range paths {
		for _, st := range p {
			if !seenIDs[st.ID] {
				seenIDs[st.ID] = true
				stepIDs = append(stepIDs, st.ID)
			}
		}
	}
	var subjectIDs map[int64]bool
	if len(stepIDs) > 0 {
		subjectIDs = make(map[int64]bool, len(paths))
		rows, err := tx.Query(ctx, `SELECT id FROM component_occurrence WHERE id=ANY($1) AND category='subject'`, stepIDs)
		if err != nil {
			return nil, err
		}
		var id int64
		if _, err := pgx.ForEachRow(rows, []any{&id}, func() error {
			subjectIDs[id] = true
			return nil
		}); err != nil {
			return nil, err
		}
	}
	type pathStep struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	normPaths := make([][]pathStep, len(paths))
	for i, p := range paths {
		normPaths[i] = make([]pathStep, len(p))
		for j, st := range p {
			ver := st.Version
			if subjectIDs[st.ID] {
				ver = ""
			}
			normPaths[i][j] = pathStep{Name: st.Name, Version: ver}
		}
	}
	pathBytes, err := json.Marshal(normPaths)
	if err != nil {
		return nil, err
	}
	depSum := sha256.Sum256(pathBytes)
	normRepo := normalizeRepoURL(repoURL)
	sha := strings.ToLower(strings.TrimSpace(commitSHA))
	raw, err := json.Marshal([]any{serviceID, vulnID, pkgCoord, surfaceRev, hex.EncodeToString(depSum[:]), normRepo, sha})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return sum[:], nil
}

type cachedHit struct {
	ID              int64
	SurfaceID       *int64
	SurfaceRevision int
	Verdict         string
	Confidence      *float64
	EvidenceChain   json.RawMessage
	SearchScope     string
	SourceHash      string
}

// lookupCache matches only primary completed rows that were not overridden by a
// human as 'used' (preventing false-negative 'not_used' cache reuse).
func lookupCache(ctx context.Context, tx pgx.Tx, cacheKey []byte) (*cachedHit, error) {
	if len(cacheKey) == 0 {
		return nil, nil
	}
	var hit cachedHit
	err := tx.QueryRow(ctx, `SELECT id,surface_id,surface_revision,verdict,confidence::float8,evidence_chain,search_scope,source_hash
 FROM code_usage_assessment
 WHERE cache_key=$1
   AND superseded_at IS NULL
   AND cached_from_id IS NULL
   AND verdict IN ('used','possibly_used','not_used')
   AND review_conclusion IS DISTINCT FROM 'used'
 ORDER BY id DESC
 LIMIT 1`, cacheKey).
		Scan(&hit.ID, &hit.SurfaceID, &hit.SurfaceRevision, &hit.Verdict, &hit.Confidence, &hit.EvidenceChain, &hit.SearchScope, &hit.SourceHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &hit, nil
}
