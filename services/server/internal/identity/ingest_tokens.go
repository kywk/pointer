package identity

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const ingestTokenSelect = `jsonb_build_object(
 'id',t.id,'serviceId',t.service_id,'name',t.name,'tokenPrefix',t.token_prefix,'scopes',t.scopes,
 'createdBy',jsonb_build_object('id',ca.id,'name',ca.name),'createdAt',t.created_at,'expiresAt',t.expires_at,
 'revokedAt',t.revoked_at,'revokedBy',CASE WHEN ra.id IS NOT NULL THEN jsonb_build_object('id',ra.id,'name',ra.name) END,
 'lastUsedAt',t.last_used_at,'version',t.version)`

const ingestTokenFrom = ` FROM ingest_token t JOIN account ca ON ca.id=t.created_by LEFT JOIN account ra ON ra.id=t.revoked_by `

func (c *Call) canDeployService() error {
	var allowed bool
	if err := c.Row("SELECT can_deploy FROM visible_services($1) WHERE id=$2", c.AccountID, c.ID()).Scan(&allowed); err != nil {
		return err
	}
	if !allowed {
		return Forbidden
	}
	return nil
}

func parseTokenID(c *Call) (int64, error) {
	id, err := strconv.ParseInt(c.Req.PathValue("tokenId"), 10, 64)
	if err != nil || id < 1 {
		return 0, Missing
	}
	return id, nil
}

func newTokenSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func ingestTokens(c *Call) (any, error) {
	if err := c.canDeployService(); err != nil {
		return nil, err
	}
	return c.Newest("SELECT id FROM ingest_token WHERE service_id=$1",
		"SELECT "+ingestTokenSelect+ingestTokenFrom+"WHERE t.id=batch.id", c.ID())
}

func createIngestToken(c *Call) (any, error) {
	if err := c.canDeployService(); err != nil {
		return nil, err
	}
	var in struct {
		Name      string     `json:"name"`
		ExpiresAt *time.Time `json:"expiresAt"`
		Scopes    []string   `json:"scopes"`
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if !ValidName(in.Name) {
		return nil, Invalid
	}
	scopes := in.Scopes
	if len(scopes) == 0 {
		scopes = []string{"sbom:ingest"}
	} else {
		for _, s := range scopes {
			if s != "sbom:ingest" {
				return nil, Invalid
			}
		}
		scopes = []string{"sbom:ingest"}
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(time.Now()) {
		return nil, Invalid
	}
	if err := c.ActiveService(c.ID()); err != nil {
		return nil, err
	}
	secret, err := newTokenSecret()
	if err != nil {
		return nil, err
	}
	var id int64
	err = c.Row(`INSERT INTO ingest_token(service_id,name,token_prefix,secret_hash,scopes,created_by,expires_at)
 VALUES($1,$2,'',$3,$4,$5,$6) RETURNING id`, c.ID(), in.Name, digest(secret), scopes, c.AccountID, in.ExpiresAt).Scan(&id)
	if err != nil {
		return nil, err
	}
	token := fmt.Sprintf("%d.%s", id, secret)
	prefix := fmt.Sprintf("%d.%s", id, secret[:6])
	if _, err = c.Tx.Exec(c, "UPDATE ingest_token SET token_prefix=$2 WHERE id=$1", id, prefix); err != nil {
		return nil, err
	}
	if err = c.Audit("ingest_token.create", fmt.Sprint(id), "success"); err != nil {
		return nil, err
	}
	var data json.RawMessage
	err = c.Row("SELECT "+ingestTokenSelect+"||jsonb_build_object('token',$2::text)"+ingestTokenFrom+"WHERE t.id=$1", id, token).Scan(&data)
	return data, err
}

func rotateIngestToken(c *Call) (any, error) {
	if err := c.canDeployService(); err != nil {
		return nil, err
	}
	tokenID, err := parseTokenID(c)
	if err != nil {
		return nil, err
	}
	var in struct {
		Version int64 `json:"version"`
	}
	if err = c.Read(&in); err != nil {
		return nil, err
	}
	if err = c.ActiveService(c.ID()); err != nil {
		return nil, err
	}
	var version int64
	var revokedAt *time.Time
	err = c.Row("SELECT version,revoked_at FROM ingest_token WHERE id=$1 AND service_id=$2 FOR UPDATE", tokenID, c.ID()).Scan(&version, &revokedAt)
	if err != nil {
		return nil, err
	}
	if revokedAt != nil || version != in.Version {
		return nil, Conflict
	}
	secret, err := newTokenSecret()
	if err != nil {
		return nil, err
	}
	token := fmt.Sprintf("%d.%s", tokenID, secret)
	prefix := fmt.Sprintf("%d.%s", tokenID, secret[:6])
	if _, err = c.Tx.Exec(c, "UPDATE ingest_token SET secret_hash=$2,token_prefix=$3,version=version+1 WHERE id=$1",
		tokenID, digest(secret), prefix); err != nil {
		return nil, err
	}
	if err = c.Audit("ingest_token.rotate", fmt.Sprint(tokenID), "success"); err != nil {
		return nil, err
	}
	var data json.RawMessage
	err = c.Row("SELECT "+ingestTokenSelect+"||jsonb_build_object('token',$2::text)"+ingestTokenFrom+"WHERE t.id=$1", tokenID, token).Scan(&data)
	return data, err
}

func revokeIngestToken(c *Call) (any, error) {
	if err := c.canDeployService(); err != nil {
		return nil, err
	}
	tokenID, err := parseTokenID(c)
	if err != nil {
		return nil, err
	}
	var in struct {
		Version *int64 `json:"version"`
	}
	decoder := json.NewDecoder(c.Req.Body)
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&in); err != nil && !errors.Is(err, io.EOF) {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			return nil, err
		}
		return nil, Invalid
	} else if err == nil {
		if err = decoder.Decode(new(any)); err != io.EOF {
			var large *http.MaxBytesError
			if errors.As(err, &large) {
				return nil, err
			}
			return nil, Invalid
		}
	}
	if err = c.ActiveService(c.ID()); err != nil {
		return nil, err
	}
	var version int64
	var revokedAt *time.Time
	err = c.Row("SELECT version,revoked_at FROM ingest_token WHERE id=$1 AND service_id=$2 FOR UPDATE", tokenID, c.ID()).Scan(&version, &revokedAt)
	if err != nil {
		return nil, err
	}
	if revokedAt != nil || in.Version != nil && version != *in.Version {
		return nil, Conflict
	}
	if _, err = c.Tx.Exec(c, "UPDATE ingest_token SET revoked_at=now(),revoked_by=$2,version=version+1 WHERE id=$1", tokenID, c.AccountID); err != nil {
		return nil, err
	}
	return c.Changed("ingest_token.revoke", tokenID)
}

// AuthorizeIngest authenticates a Bearer <id>.<secret> ingest token for the
// service in the path and checks the required scope. On denial it returns a
// non-nil Problem as denied after recording a rate-limited audit event.
func (c *Call) AuthorizeIngest(scope string) (tokenID int64, denied any, err error) {
	tokenID, denied, err = c.checkIngest(scope)
	if err != nil || denied != nil {
		return 0, denied, err
	}
	_, err = c.Tx.Exec(c, "UPDATE ingest_token SET last_used_at=now() WHERE id=$1", tokenID)
	return tokenID, nil, err
}

// CheckIngest checks upload access without recording a successful use. A
// malformed body must not advance last_used_at.
func (c *Call) CheckIngest(scope string) (any, error) {
	_, denied, err := c.checkIngest(scope)
	c.actor = ""
	return denied, err
}

func (c *Call) checkIngest(scope string) (tokenID int64, denied any, err error) {
	tokenID, err = c.authorizeIngest(c.ID(), scope)
	if errors.Is(err, Forbidden) || errors.Is(err, unauthorized) || errors.Is(err, disabled) {
		if c.actor == "" {
			c.actor = "anonymous"
		}
		return 0, err, c.auditDenial("sbom.ingest.access")
	}
	return tokenID, nil, err
}

// MissingIngestJob hides ownership while retaining the same bounded denial audit as uploads.
func (c *Call) MissingIngestJob() (any, error) {
	return Missing, c.auditDenial("sbom.ingest.access")
}

func (c *Call) authorizeIngest(service int64, scope string) (int64, error) {
	bearer, ok := strings.CutPrefix(c.Req.Header.Get("Authorization"), "Bearer ")
	raw, secret, found := strings.Cut(bearer, ".")
	id, err := strconv.ParseInt(raw, 10, 64)
	if !ok || !found || err != nil || id <= 0 || secret == "" {
		return 0, unauthorized
	}
	var tokenServiceID int64
	var secretHash []byte
	var scopes []string
	var expiresAt, revokedAt *time.Time
	err = c.Row(`SELECT service_id,secret_hash,scopes,expires_at,revoked_at FROM ingest_token WHERE id=$1 FOR UPDATE`, id).
		Scan(&tokenServiceID, &secretHash, &scopes, &expiresAt, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, unauthorized
	}
	if err != nil {
		return 0, err
	}
	if revokedAt != nil || expiresAt != nil && !expiresAt.After(time.Now()) ||
		subtle.ConstantTimeCompare(digest(secret), secretHash) != 1 {
		return 0, unauthorized
	}
	c.actor = fmt.Sprintf("ingest:%d", id)
	if tokenServiceID != service || !slices.Contains(scopes, scope) {
		return 0, Forbidden
	}
	if err = c.ActiveService(service); err != nil {
		return 0, err
	}
	return id, nil
}
