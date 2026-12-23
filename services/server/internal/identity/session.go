package identity

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/alexedwards/argon2id"
	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp/totp"
)

const (
	sessionCookie   = "__Host-pointer"
	formCookie      = "__Host-pointer-form"
	challengeCookie = "__Host-pointer-mfa"
)

func (c *call) cookie(key string) string {
	cookie, err := c.req.Cookie(key)
	if err != nil {
		return ""
	}
	return cookie.Value
}
func (c *call) setCookie(name, value string, seconds int) {
	c.cookies = append(c.cookies, &http.Cookie{Name: name, Value: value, MaxAge: seconds, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func options(c *call) (any, error) {
	csrf := rand.Text()
	c.setCookie(formCookie, csrf, 600)
	return map[string]any{"csrf": csrf, "oidc": c.issuer != "", "requireMfa": c.mfaAll}, nil
}

func (c *call) authenticate() error {
	token := c.cookie(sessionCookie)
	if token == "" {
		return unauthorized
	}
	var verified bool
	err := c.row(`SELECT a.id,a.name,a.roles,s.mfa FROM web_session s JOIN account a ON a.id=s.account_id
 WHERE s.digest=$1 AND s.expires_at>now() AND a.enabled FOR SHARE OF a,s`, digest(token)).Scan(&c.accountID, &c.name, &c.roles, &verified)
	if errors.Is(err, pgx.ErrNoRows) {
		return unauthorized
	}
	if err != nil {
		return err
	}
	if (len(c.roles) > 0 || c.mfaAll) && !verified {
		return forbidden
	}
	c.actor = fmt.Sprintf("account:%d", c.accountID)
	c.csrf = base64.RawURLEncoding.EncodeToString(digest("csrf:" + token))
	if c.req.Method != "GET" && c.req.Method != "HEAD" && !c.validCSRF(c.csrf) {
		return forbidden
	}
	return nil
}

func (c *call) issueSession(id int64, verified bool) (any, error) {
	token := rand.Text()
	c.actor = fmt.Sprintf("account:%d", id)
	if _, err := c.tx.Exec(c, `INSERT INTO web_session(digest,account_id,mfa,expires_at)
 VALUES($1,$2,$3,now()+$4*interval '1 second')`, digest(token), id, verified, c.ttl.Seconds()); err != nil {
		return nil, err
	}
	c.setCookie(sessionCookie, token, int(c.ttl.Seconds()))
	c.setCookie(challengeCookie, "", -1)
	c.setCookie(formCookie, "", -1)
	return map[string]bool{"mfaRequired": false}, c.audit("login", fmt.Sprint(id), "success")
}

func me(c *call) (any, error) {
	var memberships []map[string]any
	err := c.row(`SELECT coalesce(jsonb_agg(jsonb_build_object('teamId',team_id,'role',role) ORDER BY team_id),'[]')
 FROM membership WHERE account_id=$1`, c.accountID).Scan(&memberships)
	return map[string]any{"id": c.accountID, "name": c.name, "roles": c.roles, "memberships": memberships, "csrf": c.csrf}, err
}

func logout(c *call) (any, error) {
	_, err := c.tx.Exec(c, "DELETE FROM web_session WHERE digest=$1", digest(c.cookie(sessionCookie)))
	if err != nil {
		return nil, err
	}
	c.setCookie(sessionCookie, "", -1)
	return c.changed("logout", c.accountID)
}

func (c *call) attempts(name string) error {
	var failures int
	err := c.row(`INSERT INTO login_attempt(handle,expires_at) VALUES($1,now()+interval '15 minutes')
 ON CONFLICT (handle) DO UPDATE SET
 failures=CASE WHEN login_attempt.expires_at<=now() THEN 0 ELSE login_attempt.failures END,
 expires_at=CASE WHEN login_attempt.expires_at<=now() THEN excluded.expires_at ELSE login_attempt.expires_at END
 RETURNING failures`, digest(name)).Scan(&failures)
	if err != nil {
		return err
	}
	if failures >= c.limit {
		return limited
	}
	return nil
}

func (c *call) failed(name string) (any, error) {
	_, err := c.tx.Exec(c, "UPDATE login_attempt SET failures=failures+1 WHERE handle=$1", digest(name))
	return unauthorized, err
}
func (c *call) success(name string, id int64, verified bool) (any, error) {
	if _, err := c.tx.Exec(c, "DELETE FROM login_attempt WHERE handle=$1", digest(name)); err != nil {
		return nil, err
	}
	return c.issueSession(id, verified)
}

func login(c *call) (any, error) {
	var in struct{ Name, Password string }
	if err := c.read(&in); err != nil {
		return nil, err
	}
	if !validName(in.Name) || len(in.Password) > 1024 {
		return nil, invalid
	}
	select {
	case c.hashSlots <- struct{}{}:
		defer func() { <-c.hashSlots }()
	default:
		return nil, limited
	}
	if err := c.attempts(in.Name); err != nil {
		return nil, err
	}
	var id int64
	var hash string
	var enrolled, admin bool
	err := c.row(`SELECT id,password_hash,totp IS NOT NULL,cardinality(roles)>0 FROM account
  WHERE name=$1 AND enabled AND password_hash IS NOT NULL FOR SHARE`, in.Name).Scan(&id, &hash, &enrolled, &admin)
	if errors.Is(err, pgx.ErrNoRows) {
		hash = c.dummyHash
	} else if err != nil {
		return nil, err
	}
	valid, err := argon2id.ComparePasswordAndHash(in.Password, hash)
	if err != nil || id == 0 || !valid {
		return c.failed(in.Name)
	}
	if !enrolled {
		if admin || c.mfaAll {
			return nil, forbidden
		}
		return c.success(in.Name, id, false)
	}
	challenge := rand.Text()
	_, err = c.tx.Exec(c, "INSERT INTO login_challenge(digest,account_id) VALUES($1,$2)", digest(challenge), id)
	if err != nil {
		return nil, err
	}
	c.setCookie(challengeCookie, challenge, 180)
	c.status = 202
	return map[string]bool{"mfaRequired": true}, nil
}

func mfa(c *call) (any, error) {
	var in struct{ Code string }
	if err := c.read(&in); err != nil {
		return nil, err
	}
	var id, last int64
	var name string
	var encrypted []byte
	err := c.row(`SELECT a.id,a.name FROM login_challenge l JOIN account a ON a.id=l.account_id
 WHERE l.digest=$1 AND l.expires_at>now() AND a.enabled`, digest(c.cookie(challengeCookie))).Scan(&id, &name)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, unauthorized
	}
	if err != nil {
		return nil, err
	}
	if err = c.attempts(name); err != nil {
		return nil, err
	}
	err = c.row(`SELECT totp,last_step FROM account WHERE id=$1 AND enabled AND EXISTS(
 SELECT FROM login_challenge WHERE digest=$2 AND expires_at>now() AND account_id=$1) FOR UPDATE`, id, digest(c.cookie(challengeCookie))).Scan(&encrypted, &last)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, unauthorized
	}
	if err != nil {
		return nil, err
	}
	seed, err := c.open(encrypted, "totp:"+name)
	if err != nil {
		return nil, unavailable
	}
	now := time.Now()
	step := now.Unix() / 30
	ok, err := totp.ValidateCustom(in.Code, seed, now, totp.ValidateOpts{Period: 30, Digits: 6})
	if !ok || err != nil || step <= last {
		return c.failed(name)
	}
	if _, err = c.tx.Exec(c, "UPDATE account SET last_step=$1 WHERE id=$2", step, id); err != nil {
		return nil, err
	}
	if _, err = c.tx.Exec(c, "DELETE FROM login_challenge WHERE account_id=$1", id); err != nil {
		return nil, err
	}
	return c.success(name, id, true)
}
