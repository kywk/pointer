package identity

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/alexedwards/argon2id"
	"github.com/jackc/pgx/v5"
)

// decodeSeed returns nil for anything but a TOTP key of a proper length.
func decodeSeed(seed string) []byte {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(seed)
	if err != nil || len(key) < 20 || len(key) > 64 {
		return nil
	}
	return key
}

func (s *Server) hashPassword(password string) (string, error) {
	if len(password) < 12 || len(password) > 1024 {
		return "", Invalid
	}
	release, err := s.hashSlot()
	if err != nil {
		return "", err
	}
	defer release()
	return argon2id.CreateHash(password, hashParams)
}

// confirm asks the signed-in person for the present factors again, since a
// session alone may be a computer left unlocked. Failures count like those of
// a sign-in. A denial is the response, so that its count is committed.
func (c *Call) confirm(password, code string) (denial any, err error) {
	if len(password) > 1024 {
		return nil, Invalid
	}
	release, err := c.hashSlot()
	if err != nil {
		return nil, err
	}
	defer release()
	if err := c.attempts(c.name); err != nil {
		return nil, err
	}
	var hash *string
	var encrypted []byte
	var last int64
	if err := c.Row("SELECT password_hash,totp,last_step FROM account WHERE id=$1", c.AccountID).Scan(&hash, &encrypted, &last); err != nil {
		return nil, err
	}
	if hash == nil {
		return nil, external
	}
	if valid, err := argon2id.ComparePasswordAndHash(password, *hash); err != nil || !valid {
		return c.failed(c.name, mismatch)
	}
	if encrypted == nil {
		return nil, nil
	}
	seed, err := c.open(encrypted, "totp:"+c.name)
	if err != nil {
		return nil, unavailable
	}
	step, ok := acceptCode(code, seed, time.Now(), last)
	if !ok {
		return c.failed(c.name, mismatch)
	}
	_, err = c.Tx.Exec(c, "UPDATE account SET last_step=$1 WHERE id=$2", step, c.AccountID)
	return nil, err
}

func changePassword(c *Call) (any, error) {
	var in struct{ Password, Code, NewPassword string }
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if len(in.NewPassword) < 12 || in.NewPassword == in.Password {
		return nil, Invalid
	}
	if denial, err := c.confirm(in.Password, in.Code); denial != nil || err != nil {
		return denial, err
	}
	c.setCookie(sessionCookie, "", -1)
	return c.replaceFactors(c.AccountID, in.NewPassword, "", 0)
}

func changeTOTP(c *Call) (any, error) {
	var in struct{ Password, Code, TOTP, NewCode string }
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if decodeSeed(in.TOTP) == nil {
		return nil, Invalid
	}
	// Both values come from the caller, so checking them first reveals nothing
	// and a slip here does not use up the present code.
	step, ok := acceptCode(in.NewCode, in.TOTP, time.Now(), -1)
	if !ok {
		return nil, newCode
	}
	if denial, err := c.confirm(in.Password, in.Code); denial != nil || err != nil {
		return denial, err
	}
	c.setCookie(sessionCookie, "", -1)
	return c.replaceFactors(c.AccountID, "", in.TOTP, step)
}

func resetAccount(c *Call) (any, error) {
	var in struct{ Password, TOTP string }
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	// The own factors change only against the present ones.
	if c.ID() == c.AccountID {
		return nil, Forbidden
	}
	return c.replaceFactors(c.ID(), in.Password, in.TOTP, -1)
}

// Rescue replaces the factors of one account from stdin. Whoever may run it on
// the host already holds the master key and the database.
func (s *Server) Rescue(ctx context.Context, in io.Reader) error {
	var input struct{ Name, Password, TOTP string }
	decoder := json.NewDecoder(io.LimitReader(in, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil {
		return Invalid
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	c := &Call{Context: ctx, Server: s, Tx: tx, actor: "host"}
	var id int64
	err = c.Row("SELECT id FROM account WHERE name=$1", input.Name).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Missing
	}
	if err != nil {
		return err
	}
	if _, err = c.replaceFactors(id, input.Password, input.TOTP, -1); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// replaceFactors stores a new password, a new TOTP key or both for a local
// account and ends everything that the old ones opened. An empty value keeps
// the stored factor, so nobody loses the second one here. Step is the last one
// used with the new key.
func (c *Call) replaceFactors(id int64, password, seed string, step int64) (any, error) {
	key := decodeSeed(seed)
	if password == "" && seed == "" || seed != "" && key == nil {
		return nil, Invalid
	}
	var hash *string
	if password != "" {
		h, err := c.hashPassword(password)
		if err != nil {
			return nil, err
		}
		hash = &h
	}
	// A sign-in locks the attempts before the account as well.
	if err := c.clearAttempts(id); err != nil {
		return nil, err
	}
	var name string
	var oidc, mustMFA bool
	var stored, sealed []byte
	if err := c.Row("SELECT name,password_hash IS NULL,cardinality(roles)>0,totp FROM account WHERE id=$1 FOR UPDATE", id).Scan(&name, &oidc, &mustMFA, &stored); err != nil {
		return nil, err
	}
	if oidc {
		return nil, external
	}
	if (mustMFA || c.mfaAll) && stored == nil && seed == "" {
		return nil, Invalid
	}
	if seed != "" {
		// The same key again would revive its used codes. After a change of the
		// master key the old one cannot be read, which must not stop a rescue.
		if old, err := c.open(stored, "totp:"+name); err == nil && bytes.Equal(decodeSeed(old), key) {
			return nil, Invalid
		}
		sealed = c.seal(seed, "totp:"+name)
	}
	if _, err := c.Tx.Exec(c, `UPDATE account SET password_hash=coalesce($2,password_hash),totp=coalesce($3::bytea,totp),
 last_step=CASE WHEN $3::bytea IS NULL THEN last_step ELSE $4 END,version=version+1 WHERE id=$1`, id, hash, sealed, step); err != nil {
		return nil, err
	}
	if err := c.clearSessions(id); err != nil {
		return nil, err
	}
	if seed != "" {
		if err := c.Audit("account.totp", fmt.Sprint(id), "success"); err != nil {
			return nil, err
		}
	}
	if hash != nil {
		if err := c.Audit("account.password", fmt.Sprint(id), "success"); err != nil {
			return nil, err
		}
	}
	return map[string]int64{"id": id}, nil
}

func (c *Call) clearAttempts(id int64) error {
	_, err := c.Tx.Exec(c, "DELETE FROM login_attempt WHERE handle=(SELECT sha256(convert_to(name,'UTF8')) FROM account WHERE id=$1)", id)
	return err
}

func unlock(c *Call) (any, error) {
	var id int64
	if err := c.Row("SELECT id FROM account WHERE id=$1", c.ID()).Scan(&id); err != nil {
		return nil, err
	}
	if err := c.clearAttempts(id); err != nil {
		return nil, err
	}
	return c.Changed("account.unlock", id)
}
