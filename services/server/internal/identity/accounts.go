package identity

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"io"
	"slices"

	"github.com/alexedwards/argon2id"
)

type membership struct {
	TeamID int64  `json:"teamId"`
	Role   string `json:"role"`
}
type permissions struct {
	Roles       []string     `json:"roles"`
	Memberships []membership `json:"memberships"`
}
type accountInput struct {
	Name     string `json:"name"`
	Password string `json:"password"`
	TOTP     string `json:"totp"`
	Subject  string `json:"subject"`
	permissions
}

// Bootstrap takes local enrollment data from stdin. Serialize concurrent
// attempts and refuse to reopen registration once any account exists.
func (s *Server) Bootstrap(ctx context.Context, in io.Reader) error {
	var input accountInput
	if json.NewDecoder(io.LimitReader(in, 4096)).Decode(&input) != nil || input.Subject != "" {
		return invalid
	}
	input.permissions = permissions{Roles: []string{"system_admin"}}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "LOCK TABLE account IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		return err
	}
	c := &call{Context: ctx, Server: s, tx: tx, actor: "bootstrap"}
	var existing bool
	if err = c.row("SELECT EXISTS (SELECT FROM account)").Scan(&existing); err != nil {
		return err
	}
	if existing {
		return conflict
	}
	if _, err = c.insertAccount(input); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func accounts(c *call) (any, error) {
	return c.page(`SELECT id,jsonb_build_object('id',id,'name',name,'roles',roles,'enabled',enabled,
 'version',version,'oidc',password_hash IS NULL,'totpEnrolled',totp IS NOT NULL,
 'memberships',coalesce((SELECT jsonb_agg(jsonb_build_object('teamId',team_id,'role',role) ORDER BY team_id)
 FROM membership WHERE account_id=a.id),'[]')) FROM account a`)
}

func createAccount(c *call) (any, error) {
	var in accountInput
	if err := c.read(&in); err != nil {
		return nil, err
	}
	return c.insertAccount(in)
}
func (p permissions) valid() bool {
	for _, r := range p.Roles {
		if r != "system_admin" && r != "security_admin" {
			return false
		}
	}
	return len(p.Roles) <= 2 && (len(p.Roles) != 2 || p.Roles[0] != p.Roles[1])
}
func (c *call) insertAccount(in accountInput) (any, error) {
	if !validName(in.Name) || !in.valid() {
		return nil, invalid
	}
	var hash *string
	var seed []byte
	if in.Subject == "" {
		if len(in.Password) < 12 || len(in.Password) > 1024 {
			return nil, invalid
		}
		if in.TOTP != "" {
			decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(in.TOTP)
			if err != nil || len(decoded) < 20 || len(decoded) > 64 {
				return nil, invalid
			}
			seed = c.seal(in.TOTP, "totp:"+in.Name)
		} else if len(in.Roles) > 0 || c.mfaAll {
			return nil, invalid
		}
		select {
		case c.hashSlots <- struct{}{}:
			defer func() { <-c.hashSlots }()
		default:
			return nil, limited
		}
		h, err := argon2id.CreateHash(in.Password, hashParams)
		if err != nil {
			return nil, err
		}
		hash = &h
	} else if in.Password != "" || in.TOTP != "" || c.issuer == "" || !validName(in.Subject) {
		return nil, invalid
	}
	var id int64
	err := c.row(`INSERT INTO account(name,password_hash,totp,roles) VALUES($1,$2,$3,coalesce($4::text[],'{}')) RETURNING id`, in.Name, hash, seed, in.Roles).Scan(&id)
	if err != nil {
		return nil, err
	}
	if in.Subject != "" {
		if _, err = c.tx.Exec(c, "INSERT INTO external_identity(account_id,issuer,subject) VALUES($1,$2,$3)", id, c.issuer, in.Subject); err != nil {
			return nil, err
		}
	}
	if err = c.setMemberships(id, in.Memberships); err != nil {
		return nil, err
	}
	return c.changed("account.create", id)
}

func (c *call) setMemberships(id int64, memberships []membership) error {
	if _, err := c.tx.Exec(c, "DELETE FROM membership WHERE account_id=$1", id); err != nil {
		return err
	}
	for _, m := range memberships {
		if _, err := c.tx.Exec(c, "INSERT INTO membership(account_id,team_id,role) VALUES($1,$2,$3)", id, m.TeamID, m.Role); err != nil {
			return err
		}
	}
	return nil
}

func updateAccount(c *call) (any, error) {
	var in struct {
		permissions
		Enabled *bool
		Version int64
	}
	if err := c.read(&in); err != nil {
		return nil, err
	}
	if !in.valid() || in.Enabled == nil || in.Memberships == nil || in.Roles == nil {
		return nil, invalid
	}
	id := c.id()
	if id == c.accountID && (!*in.Enabled || !slices.Equal(in.Roles, c.roles)) {
		return nil, forbidden
	}
	var version int64
	var canMFA bool
	if err := c.row("SELECT version,password_hash IS NULL OR totp IS NOT NULL FROM account WHERE id=$1 FOR UPDATE", id).Scan(&version, &canMFA); err != nil {
		return nil, err
	}
	if version != in.Version {
		return nil, conflict
	}
	if len(in.Roles) > 0 && !canMFA {
		return nil, invalid
	}
	if _, err := c.tx.Exec(c, "UPDATE account SET roles=$1,enabled=$2,version=version+1 WHERE id=$3", in.Roles, *in.Enabled, id); err != nil {
		return nil, err
	}
	if err := c.setMemberships(id, in.Memberships); err != nil {
		return nil, err
	}
	if err := c.clearSessions(id); err != nil {
		return nil, err
	}
	return c.changed("account.update", id)
}

func (c *call) clearSessions(id int64) error {
	if _, err := c.tx.Exec(c, "DELETE FROM login_challenge WHERE account_id=$1", id); err != nil {
		return err
	}
	_, err := c.tx.Exec(c, "DELETE FROM web_session WHERE account_id=$1", id)
	return err
}
func forceLogout(c *call) (any, error) {
	var id int64
	if err := c.row("SELECT id FROM account WHERE id=$1 FOR UPDATE", c.id()).Scan(&id); err != nil {
		return nil, err
	}
	if err := c.clearSessions(id); err != nil {
		return nil, err
	}
	return c.changed("account.logout", id)
}

func auditLog(c *call) (any, error) {
	return c.page(`SELECT id,jsonb_build_object('id',id,'actor',actor,'action',action,'target',target,
 'result',result,'at',happened_at) FROM audit_event`)
}
