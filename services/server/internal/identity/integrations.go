package identity

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

func integrations(c *call) (any, error) {
	return c.page(`SELECT id,jsonb_build_object('id',id,'name',name,'kind',kind,'serviceId',service_id,
 'environment',environment,'version',version,'revokedAt',revoked_at,'lastUsedAt',last_used_at)
 FROM integration_credential
 WHERE service_id IS NULL OR service_id IN (SELECT id FROM visible_services($1))`, c.accountID)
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

func createIntegration(c *call) (any, error) {
	var in integration
	if err := c.read(&in); err != nil {
		return nil, err
	}
	if !validName(in.Name) || !validSecret(in.Kind, in.Secret) {
		return nil, invalid
	}
	if in.Kind == "cd" {
		if in.ServiceID == nil || in.Environment == nil || !validName(*in.Environment) {
			return nil, invalid
		}
		var visible bool
		if err := c.row("SELECT EXISTS(SELECT FROM visible_services($1) WHERE id=$2)", c.accountID, *in.ServiceID).Scan(&visible); err != nil {
			return nil, err
		}
		if !visible {
			return nil, missing
		}
	} else if in.ServiceID != nil || in.Environment != nil {
		return nil, invalid
	}
	var id int64
	err := c.row(`INSERT INTO integration_credential(name,kind,service_id,environment)
 VALUES($1,$2,$3,$4) RETURNING id`, in.Name, in.Kind, in.ServiceID, in.Environment).Scan(&id)
	if err != nil {
		return nil, err
	}
	if _, err = c.tx.Exec(c, "UPDATE integration_credential SET ciphertext=$1 WHERE id=$2", c.seal(in.Secret, label(id, 1)), id); err != nil {
		return nil, err
	}
	return c.changed("integration.create", id)
}
func rotateIntegration(c *call) (any, error) { return c.modifyIntegration(false) }
func revokeIntegration(c *call) (any, error) { return c.modifyIntegration(true) }
func (c *call) modifyIntegration(revoke bool) (any, error) {
	var in struct {
		Version int64
		Secret  string
	}
	if err := c.read(&in); err != nil {
		return nil, err
	}
	var kind string
	var encrypted []byte
	var version int64
	err := c.row(`SELECT version,kind,ciphertext FROM integration_credential WHERE id=$1
 AND (service_id IS NULL OR service_id IN (SELECT id FROM visible_services($2))) FOR UPDATE`, c.id(), c.accountID).Scan(&version, &kind, &encrypted)
	if err != nil {
		return nil, err
	}
	if encrypted == nil || version != in.Version {
		return nil, conflict
	}
	if revoke {
		_, err = c.tx.Exec(c, "UPDATE integration_credential SET version=version+1,revoked_at=now(),ciphertext=NULL WHERE id=$1", c.id())
		if err != nil {
			return nil, err
		}
		return c.changed("integration.revoke", c.id())
	}
	if !validSecret(kind, in.Secret) {
		return nil, invalid
	}
	old, err := c.open(encrypted, label(c.id(), version))
	if err != nil {
		return nil, err
	}
	if old == in.Secret {
		return nil, conflict
	}
	_, err = c.tx.Exec(c, "UPDATE integration_credential SET version=version+1,ciphertext=$2 WHERE id=$1", c.id(), c.seal(in.Secret, label(c.id(), version+1)))
	if err != nil {
		return nil, err
	}
	return c.changed("integration.rotate", c.id())
}

func checkDeployment(c *call) (any, error) {
	var in struct{ Environment string }
	if err := c.read(&in); err != nil {
		return nil, err
	}
	if !validName(in.Environment) {
		return nil, invalid
	}
	if err := c.authorizeCD(c.id(), in.Environment); err != nil {
		if errors.Is(err, forbidden) || errors.Is(err, unauthorized) {
			if c.actor == "" {
				c.actor = "anonymous"
			}
			return err, c.audit("cd.access", fmt.Sprint(c.id()), "denied")
		}
		return nil, err
	}
	return map[string]bool{"allowed": true}, c.audit("cd.access", fmt.Sprint(c.id()), "success")
}

// The credential is locked through the caller's transaction so that revocation
// cannot race the authorized write. This check never consumes browser roles.
func (c *call) authorizeCD(service int64, environment string) error {
	bearer, ok := strings.CutPrefix(c.req.Header.Get("Authorization"), "Bearer ")
	raw, secret, found := strings.Cut(bearer, ".")
	id, err := strconv.ParseInt(raw, 10, 64)
	if !ok || !found || err != nil || id <= 0 {
		return unauthorized
	}
	var ciphertext []byte
	var scope, version int64
	var env string
	err = c.row(`SELECT ciphertext,service_id,environment,version FROM integration_credential
 WHERE kind='cd' AND id=$1 AND revoked_at IS NULL FOR UPDATE`, id).Scan(&ciphertext, &scope, &env, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return unauthorized
	}
	if err != nil {
		return err
	}
	key, err := c.open(ciphertext, label(id, version))
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(digest(key), digest(secret)) != 1 {
		return unauthorized
	}
	c.actor = fmt.Sprintf("cd:%d", id)
	if scope != service || env != environment {
		return forbidden
	}
	_, err = c.tx.Exec(c, "UPDATE integration_credential SET last_used_at=now() WHERE id=$1", id)
	return err
}
