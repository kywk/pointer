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
	Email    string `json:"email"`
	permissions
}

// Bootstrap takes local enrollment data from stdin. Serialize concurrent
// attempts and refuse to reopen registration once any account exists.
func (s *Server) Bootstrap(ctx context.Context, in io.Reader) error {
	var input accountInput
	if json.NewDecoder(io.LimitReader(in, 4096)).Decode(&input) != nil || input.Subject != "" {
		return Invalid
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
	c := &Call{Context: ctx, Server: s, Tx: tx, actor: "bootstrap"}
	var existing bool
	if err = c.Row("SELECT EXISTS (SELECT FROM account)").Scan(&existing); err != nil {
		return err
	}
	if existing {
		return Conflict
	}
	if _, err = c.insertAccount(input); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func accounts(c *Call) (any, error) {
	return c.Page(`SELECT id,jsonb_build_object('id',id,'name',name,'roles',roles,'enabled',enabled,
 'email',email,'version',version,'oidc',password_hash IS NULL,'totpEnrolled',totp IS NOT NULL,
 'memberships',coalesce((SELECT jsonb_agg(jsonb_build_object('teamId',team_id,'role',role) ORDER BY team_id)
 FROM membership WHERE account_id=a.id),'[]')) FROM account a`)
}

func createAccount(c *Call) (any, error) {
	var in accountInput
	if err := c.Read(&in); err != nil {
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
func (c *Call) insertAccount(in accountInput) (any, error) {
	if !ValidName(in.Name) || !in.valid() || in.Email != "" && !ValidAddress(in.Email) {
		return nil, Invalid
	}
	var hash *string
	var seed []byte
	if in.Subject == "" {
		if len(in.Password) < 12 || len(in.Password) > 1024 {
			return nil, Invalid
		}
		if in.TOTP != "" {
			decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(in.TOTP)
			if err != nil || len(decoded) < 20 || len(decoded) > 64 {
				return nil, Invalid
			}
			seed = c.seal(in.TOTP, "totp:"+in.Name)
		} else if len(in.Roles) > 0 || c.mfaAll {
			return nil, Invalid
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
	} else if in.Password != "" || in.TOTP != "" || c.issuer == "" || !ValidName(in.Subject) {
		return nil, Invalid
	}
	var id int64
	err := c.Row(`INSERT INTO account(name,password_hash,totp,roles,email) VALUES($1,$2,$3,coalesce($4::text[],'{}'),nullif(lower($5),'')) RETURNING id`, in.Name, hash, seed, in.Roles, in.Email).Scan(&id)
	if err != nil {
		return nil, err
	}
	if in.Subject != "" {
		if _, err = c.Tx.Exec(c, "INSERT INTO external_identity(account_id,issuer,subject) VALUES($1,$2,$3)", id, c.issuer, in.Subject); err != nil {
			return nil, err
		}
	}
	if err = c.setMemberships(id, in.Memberships); err != nil {
		return nil, err
	}
	return c.Changed("account.create", id)
}

func (c *Call) setMemberships(id int64, memberships []membership) error {
	if _, err := c.Tx.Exec(c, "DELETE FROM membership WHERE account_id=$1", id); err != nil {
		return err
	}
	for _, m := range memberships {
		if _, err := c.Tx.Exec(c, "INSERT INTO membership(account_id,team_id,role) VALUES($1,$2,$3)", id, m.TeamID, m.Role); err != nil {
			return err
		}
	}
	return nil
}

func updateAccount(c *Call) (any, error) {
	var in struct {
		permissions
		Enabled *bool
		Email   *string // Missing keeps the address, empty removes it.
		Version int64
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if !in.valid() || in.Enabled == nil || in.Memberships == nil || in.Roles == nil || in.Email != nil && *in.Email != "" && !ValidAddress(*in.Email) {
		return nil, Invalid
	}
	id := c.ID()
	if id == c.AccountID && (!*in.Enabled || !slices.Equal(in.Roles, c.roles)) {
		return nil, Forbidden
	}
	var version int64
	var canMFA bool
	if err := c.Row("SELECT version,password_hash IS NULL OR totp IS NOT NULL FROM account WHERE id=$1 FOR UPDATE", id).Scan(&version, &canMFA); err != nil {
		return nil, err
	}
	if version != in.Version {
		return nil, Conflict
	}
	if len(in.Roles) > 0 && !canMFA {
		return nil, Invalid
	}
	if _, err := c.Tx.Exec(c, "UPDATE account SET roles=$1,enabled=$2,version=version+1,email=CASE WHEN $4::text IS NULL THEN email ELSE nullif(lower($4),'') END WHERE id=$3", in.Roles, *in.Enabled, id, in.Email); err != nil {
		return nil, err
	}
	if err := c.setMemberships(id, in.Memberships); err != nil {
		return nil, err
	}
	if err := c.clearSessions(id); err != nil {
		return nil, err
	}
	return c.Changed("account.update", id)
}

func (c *Call) clearSessions(id int64) error {
	if _, err := c.Tx.Exec(c, "DELETE FROM login_challenge WHERE account_id=$1", id); err != nil {
		return err
	}
	_, err := c.Tx.Exec(c, "DELETE FROM web_session WHERE account_id=$1", id)
	return err
}
func forceLogout(c *Call) (any, error) {
	var id int64
	if err := c.Row("SELECT id FROM account WHERE id=$1 FOR UPDATE", c.ID()).Scan(&id); err != nil {
		return nil, err
	}
	if err := c.clearSessions(id); err != nil {
		return nil, err
	}
	return c.Changed("account.logout", id)
}

func auditLog(c *Call) (any, error) {
	return c.Newest("SELECT id FROM audit_event", `SELECT jsonb_build_object('id',e.id,'actor',e.actor,'action',e.action,'target',e.target,
 'result',e.result,'at',e.happened_at) FROM audit_event e WHERE e.id=batch.id`)
}
