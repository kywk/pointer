package identity

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

func integrations(c *Call) (any, error) {
	return c.Page(`SELECT id,jsonb_build_object('id',id,'name',name,'kind',kind,'serviceId',service_id,
 'environment',environment,'version',version,'revokedAt',revoked_at,'lastUsedAt',last_used_at)
 FROM integration_credential
 WHERE service_id IS NULL OR service_id IN (SELECT id FROM visible_services($1))`, c.AccountID)
}

type integration struct {
	Name        string
	Kind        string
	ServiceID   *int64
	Environment *string
	Secret      string
}

func validSecret(kind, secret string) bool {
	if len(secret) == 0 || len(secret) > 8192 {
		return false
	}
	return kind != "cd" || len(secret) >= 32 && !strings.ContainsAny(secret, " \r\n\t")
}
func label(id, version int64) string { return fmt.Sprintf("integration:%d:%d", id, version) }

func createIntegration(c *Call) (any, error) {
	var in integration
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if !ValidName(in.Name) || !validSecret(in.Kind, in.Secret) {
		return nil, Invalid
	}
	if in.Kind == "cd" {
		if in.ServiceID == nil || in.Environment == nil || !ValidName(*in.Environment) {
			return nil, Invalid
		}
		var visible bool
		if err := c.Row("SELECT EXISTS(SELECT FROM visible_services($1) WHERE id=$2)", c.AccountID, *in.ServiceID).Scan(&visible); err != nil {
			return nil, err
		}
		if !visible {
			return nil, Missing
		}
	} else if in.ServiceID != nil || in.Environment != nil {
		return nil, Invalid
	}
	var id int64
	err := c.Row(`INSERT INTO integration_credential(name,kind,service_id,environment)
 VALUES($1,$2,$3,$4) RETURNING id`, in.Name, in.Kind, in.ServiceID, in.Environment).Scan(&id)
	if err != nil {
		return nil, err
	}
	if _, err = c.Tx.Exec(c, "UPDATE integration_credential SET ciphertext=$1 WHERE id=$2", c.seal(in.Secret, label(id, 1)), id); err != nil {
		return nil, err
	}
	return c.Changed("integration.create", id)
}
func rotateIntegration(c *Call) (any, error) { return c.modifyIntegration(false) }
func revokeIntegration(c *Call) (any, error) { return c.modifyIntegration(true) }
func (c *Call) modifyIntegration(revoke bool) (any, error) {
	var in struct {
		Version int64
		Secret  string
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	var kind string
	var encrypted []byte
	var version int64
	err := c.Row(`SELECT version,kind,ciphertext FROM integration_credential WHERE id=$1
 AND (service_id IS NULL OR service_id IN (SELECT id FROM visible_services($2))) FOR UPDATE`, c.ID(), c.AccountID).Scan(&version, &kind, &encrypted)
	if err != nil {
		return nil, err
	}
	if encrypted == nil || version != in.Version {
		return nil, Conflict
	}
	if revoke {
		_, err = c.Tx.Exec(c, "UPDATE integration_credential SET version=version+1,revoked_at=now(),ciphertext=NULL WHERE id=$1", c.ID())
		if err != nil {
			return nil, err
		}
		return c.Changed("integration.revoke", c.ID())
	}
	if !validSecret(kind, in.Secret) {
		return nil, Invalid
	}
	old, err := c.open(encrypted, label(c.ID(), version))
	if err != nil {
		return nil, err
	}
	if old == in.Secret {
		return nil, Conflict
	}
	_, err = c.Tx.Exec(c, "UPDATE integration_credential SET version=version+1,ciphertext=$2 WHERE id=$1", c.ID(), c.seal(in.Secret, label(c.ID(), version+1)))
	if err != nil {
		return nil, err
	}
	return c.Changed("integration.rotate", c.ID())
}

func checkDeployment(c *Call) (any, error) {
	var in struct{ Environment string }
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if !ValidName(in.Environment) {
		return nil, Invalid
	}
	if _, denied, err := c.AuthorizeCD(in.Environment); err != nil || denied != nil {
		return denied, err
	}
	return map[string]bool{"allowed": true}, c.Audit("cd.access", fmt.Sprint(c.ID()), "success")
}

// AuthorizeCD returns the credential that may report on this environment of the
// service in the path. The caller must answer with a denial that is not nil,
// which commits its audit event.
func (c *Call) AuthorizeCD(environment string) (credential int64, denied any, err error) {
	credential, err = c.authorizeCD(c.ID(), environment)
	if errors.Is(err, Forbidden) || errors.Is(err, unauthorized) || errors.Is(err, disabled) {
		if c.actor == "" {
			c.actor = "anonymous"
		}
		return 0, err, c.auditDenial("cd.access")
	}
	return credential, nil, err
}

// auditDenial keeps repeated denials from filling the audit. Per hour, action,
// and credential (or all unknown callers together), it keeps the first denial
// and one row that counts the further ones.
func (c *Call) auditDenial(action string) error {
	// Concurrent first denials would otherwise each add a row.
	if _, err := c.Tx.Exec(c, "SELECT pg_advisory_xact_lock(hashtext($1||':'||$2))", action, c.actor); err != nil {
		return err
	}
	const recent = ` FROM audit_event WHERE happened_at>now()-interval '1 hour' AND action=$1 AND actor=$2 AND result`
	counted, err := c.Tx.Exec(c, `UPDATE audit_event SET result='denied×'||(substr(result,8)::bigint+1)
 WHERE id=(SELECT id`+recent+` LIKE 'denied×%' ORDER BY id DESC LIMIT 1)`, action, c.actor)
	if err != nil || counted.RowsAffected() > 0 {
		return err
	}
	var first bool
	if err := c.Row("SELECT NOT EXISTS(SELECT"+recent+"='denied')", action, c.actor).Scan(&first); err != nil {
		return err
	}
	result := "denied×1"
	if first {
		result = "denied"
	}
	return c.Audit(action, fmt.Sprint(c.ID()), result)
}

// The credential is locked through the caller's transaction so that revocation
// cannot race the authorized write. This check never consumes browser roles.
func (c *Call) authorizeCD(service int64, environment string) (int64, error) {
	bearer, ok := strings.CutPrefix(c.Req.Header.Get("Authorization"), "Bearer ")
	raw, secret, found := strings.Cut(bearer, ".")
	id, err := strconv.ParseInt(raw, 10, 64)
	if !ok || !found || err != nil || id <= 0 {
		return 0, unauthorized
	}
	var ciphertext []byte
	var scope, version int64
	var env string
	err = c.Row(`SELECT ciphertext,service_id,environment,version FROM integration_credential
 WHERE kind='cd' AND id=$1 AND revoked_at IS NULL FOR UPDATE`, id).Scan(&ciphertext, &scope, &env, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, unauthorized
	}
	if err != nil {
		return 0, err
	}
	key, err := c.open(ciphertext, label(id, version))
	if err != nil {
		return 0, err
	}
	if subtle.ConstantTimeCompare(digest(key), digest(secret)) != 1 {
		return 0, unauthorized
	}
	c.actor = fmt.Sprintf("cd:%d", id)
	if scope != service || env != environment {
		return 0, Forbidden
	}
	if err = c.ActiveService(service); err != nil {
		return 0, err
	}
	_, err = c.Tx.Exec(c, "UPDATE integration_credential SET last_used_at=now() WHERE id=$1", id)
	return id, err
}

// OpenIntegration decrypts a credential of one kind for a module that is about
// to use it. A revoked credential is missing.
func (s *Server) OpenIntegration(ctx context.Context, tx pgx.Tx, id int64, kind string) (string, error) {
	var encrypted []byte
	var version int64
	err := tx.QueryRow(ctx, "UPDATE integration_credential SET last_used_at=now() WHERE id=$1 AND kind=$2 AND ciphertext IS NOT NULL RETURNING ciphertext,version", id, kind).
		Scan(&encrypted, &version)
	if err != nil {
		return "", err
	}
	return s.open(encrypted, label(id, version))
}

// VerifyKey fails unless the master key opens everything that was stored with
// it. It names no account and no credential.
func (s *Server) VerifyKey(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `SELECT totp,'totp:'||name FROM account WHERE totp IS NOT NULL
 UNION ALL SELECT ciphertext,'integration:'||id||':'||version FROM integration_credential WHERE ciphertext IS NOT NULL`)
	if err != nil {
		return err
	}
	var stored []byte
	var purpose string
	failed, total := 0, 0
	if _, err = pgx.ForEachRow(rows, []any{&stored, &purpose}, func() error {
		total++
		if _, err := s.open(stored, purpose); err != nil {
			failed++
		}
		return nil
	}); err != nil {
		return err
	}
	if failed > 0 {
		return fmt.Errorf("MASTER_KEY does not open %d of %d stored secrets", failed, total)
	}
	return nil
}

// Origin is the address under which people open Pointer.
func (s *Server) Origin() string { return s.origin }
