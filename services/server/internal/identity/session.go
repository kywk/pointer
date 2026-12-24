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

func (c *Call) cookie(key string) string {
	cookie, err := c.Req.Cookie(key)
	if err != nil {
		return ""
	}
	return cookie.Value
}
func (c *Call) setCookie(name, value string, seconds int) {
	c.cookies = append(c.cookies, &http.Cookie{Name: name, Value: value, MaxAge: seconds, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func options(c *Call) (any, error) {
	csrf := rand.Text()
	c.setCookie(formCookie, csrf, 600)
	return map[string]any{"csrf": csrf, "oidc": c.issuer != "", "requireMfa": c.mfaAll}, nil
}

func (c *Call) authenticate() error {
	token := c.cookie(sessionCookie)
	if token == "" {
		return unauthorized
	}
	var verified bool
	err := c.Row(`SELECT a.id,a.name,a.roles,s.mfa FROM web_session s JOIN account a ON a.id=s.account_id
 WHERE s.digest=$1 AND s.expires_at>now() AND a.enabled FOR SHARE OF a,s`, digest(token)).Scan(&c.AccountID, &c.name, &c.roles, &verified)
	if errors.Is(err, pgx.ErrNoRows) {
		return unauthorized
	}
	if err != nil {
		return err
	}
	if (len(c.roles) > 0 || c.mfaAll) && !verified {
		return Forbidden
	}
	c.actor = fmt.Sprintf("account:%d", c.AccountID)
	c.csrf = base64.RawURLEncoding.EncodeToString(digest("csrf:" + token))
	if c.Req.Method != "GET" && c.Req.Method != "HEAD" && !c.validCSRF(c.csrf) {
		return Forbidden
	}
	return nil
}

func (c *Call) issueSession(id int64, verified bool) (any, error) {
	token := rand.Text()
	c.actor = fmt.Sprintf("account:%d", id)
	if _, err := c.Tx.Exec(c, `INSERT INTO web_session(digest,account_id,mfa,expires_at)
 VALUES($1,$2,$3,now()+$4*interval '1 second')`, digest(token), id, verified, c.ttl.Seconds()); err != nil {
		return nil, err
	}
	c.setCookie(sessionCookie, token, int(c.ttl.Seconds()))
	c.setCookie(challengeCookie, "", -1)
	c.setCookie(formCookie, "", -1)
	return map[string]bool{"mfaRequired": false}, c.Audit("login", fmt.Sprint(id), "success")
}

func me(c *Call) (any, error) {
	var memberships []map[string]any
	err := c.Row(`SELECT coalesce(jsonb_agg(jsonb_build_object('teamId',team_id,'role',role) ORDER BY team_id),'[]')
 FROM membership WHERE account_id=$1`, c.AccountID).Scan(&memberships)
	if err != nil {
		return nil, err
	}
	var oidc, enrolled bool
	err = c.Row("SELECT password_hash IS NULL,totp IS NOT NULL FROM account WHERE id=$1", c.AccountID).Scan(&oidc, &enrolled)
	return map[string]any{"id": c.AccountID, "name": c.name, "roles": c.roles, "memberships": memberships, "csrf": c.csrf,
		"oidc": oidc, "totpEnrolled": enrolled}, err
}

func logout(c *Call) (any, error) {
	_, err := c.Tx.Exec(c, "DELETE FROM web_session WHERE digest=$1", digest(c.cookie(sessionCookie)))
	if err != nil {
		return nil, err
	}
	c.setCookie(sessionCookie, "", -1)
	return c.Changed("logout", c.AccountID)
}

func (c *Call) attempts(name string) error {
	var failures int
	err := c.Row(`INSERT INTO login_attempt(handle,expires_at) VALUES($1,now()+interval '15 minutes')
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

// failed counts one failure and answers with the given denial. Only the failure
// that locks the name is recorded. A name without an account may be a password
// typed into the wrong field, so it stays out of the record.
func (c *Call) failed(name string, denial Problem) (any, error) {
	var failures int
	if err := c.Row("UPDATE login_attempt SET failures=failures+1 WHERE handle=$1 RETURNING failures", digest(name)).Scan(&failures); err != nil {
		return nil, err
	}
	if failures != c.limit {
		return denial, nil
	}
	_, err := c.Tx.Exec(c, `INSERT INTO audit_event(actor,action,target,result)
 VALUES('system','login.lock',coalesce((SELECT id::text FROM account WHERE name=$1),'unknown'),'denied')`, name)
	return denial, err
}

// acceptCode checks a TOTP code and returns its step. Clocks may differ by one
// step either way. A step at or before last was used already.
func acceptCode(code, seed string, now time.Time, last int64) (int64, bool) {
	current := now.Unix() / 30
	for step := max(current-1, last+1); step <= current+1; step++ {
		if ok, err := totp.ValidateCustom(code, seed, time.Unix(step*30, 0), totp.ValidateOpts{Period: 30, Digits: 6}); ok && err == nil {
			return step, true
		}
	}
	return 0, false
}

// hashSlot bounds the memory that password hashing may take at once.
func (s *Server) hashSlot() (release func(), err error) {
	select {
	case s.hashSlots <- struct{}{}:
		return func() { <-s.hashSlots }, nil
	default:
		return nil, limited
	}
}
func (c *Call) success(name string, id int64, verified bool) (any, error) {
	if _, err := c.Tx.Exec(c, "DELETE FROM login_attempt WHERE handle=$1", digest(name)); err != nil {
		return nil, err
	}
	return c.issueSession(id, verified)
}

func login(c *Call) (any, error) {
	var in struct{ Name, Password string }
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if !ValidName(in.Name) || len(in.Password) > 1024 {
		return nil, Invalid
	}
	release, err := c.hashSlot()
	if err != nil {
		return nil, err
	}
	defer release()
	if err := c.attempts(in.Name); err != nil {
		return nil, err
	}
	var id int64
	var hash string
	var enrolled, admin bool
	err = c.Row(`SELECT id,password_hash,totp IS NOT NULL,cardinality(roles)>0 FROM account
  WHERE name=$1 AND enabled AND password_hash IS NOT NULL FOR SHARE`, in.Name).Scan(&id, &hash, &enrolled, &admin)
	if errors.Is(err, pgx.ErrNoRows) {
		hash = c.dummyHash
	} else if err != nil {
		return nil, err
	}
	valid, err := argon2id.ComparePasswordAndHash(in.Password, hash)
	if err != nil || id == 0 || !valid {
		return c.failed(in.Name, unauthorized)
	}
	if !enrolled {
		if admin || c.mfaAll {
			return nil, Forbidden
		}
		return c.success(in.Name, id, false)
	}
	challenge := rand.Text()
	_, err = c.Tx.Exec(c, "INSERT INTO login_challenge(digest,account_id) VALUES($1,$2)", digest(challenge), id)
	if err != nil {
		return nil, err
	}
	c.setCookie(challengeCookie, challenge, 180)
	c.Status = 202
	return map[string]bool{"mfaRequired": true}, nil
}

func mfa(c *Call) (any, error) {
	var in struct{ Code string }
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	var id, last int64
	var name string
	var encrypted []byte
	err := c.Row(`SELECT a.id,a.name FROM login_challenge l JOIN account a ON a.id=l.account_id
 WHERE l.digest=$1 AND l.expires_at>now() AND a.enabled`, digest(c.cookie(challengeCookie))).Scan(&id, &name)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, expired
	}
	if err != nil {
		return nil, err
	}
	if err = c.attempts(name); err != nil {
		return nil, err
	}
	err = c.Row(`SELECT totp,last_step FROM account WHERE id=$1 AND enabled AND EXISTS(
 SELECT FROM login_challenge WHERE digest=$2 AND expires_at>now() AND account_id=$1) FOR UPDATE`, id, digest(c.cookie(challengeCookie))).Scan(&encrypted, &last)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, expired
	}
	if err != nil {
		return nil, err
	}
	seed, err := c.open(encrypted, "totp:"+name)
	if err != nil {
		return nil, unavailable
	}
	step, ok := acceptCode(in.Code, seed, time.Now(), last)
	if !ok {
		return c.failed(name, unauthorized)
	}
	// The wait for the account may have outlasted a reset that removed the challenge.
	tag, err := c.Tx.Exec(c, "DELETE FROM login_challenge WHERE digest=$1", digest(c.cookie(challengeCookie)))
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, expired
	}
	if _, err = c.Tx.Exec(c, "UPDATE account SET last_step=$1 WHERE id=$2", step, id); err != nil {
		return nil, err
	}
	if _, err = c.Tx.Exec(c, "DELETE FROM login_challenge WHERE account_id=$1", id); err != nil {
		return nil, err
	}
	return c.success(name, id, true)
}
