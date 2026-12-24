package identity_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/pquerna/otp/totp"
	"pointer/server/internal/identity"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

func newSeed() string {
	seed := make([]byte, 20)
	rand.Read(seed)
	return base32.StdEncoding.EncodeToString(seed)
}

// code belongs to the step that lies offset steps from now.
func code(t *testing.T, seed string, offset int) string {
	t.Helper()
	if left := 30*time.Second - time.Duration(time.Now().UnixNano()%int64(30*time.Second)); left < 3*time.Second {
		time.Sleep(left)
	}
	c, err := totp.GenerateCode(seed, time.Now().Add(time.Duration(offset)*30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type person struct{ name, password, seed string }

func (p person) fields(roles ...string) map[string]any {
	return map[string]any{"password": p.password, "totp": p.seed, "roles": roles}
}

func (p person) enter(t *testing.T, s *testapi.Server, offset, status int) *testapi.Client {
	t.Helper()
	return p.present(t, s, code(t, p.seed, offset), status)
}

// present signs in with a given code. A test of a used code has to keep it,
// since the code of the same offset is another one half a minute later.
func (p person) present(t *testing.T, s *testapi.Server, code string, status int) *testapi.Client {
	t.Helper()
	c := s.Visitor()
	c.Do("POST", "sessions", map[string]any{"name": p.name, "password": p.password}, 202)
	c.Do("POST", "sessions/mfa", map[string]any{"code": code}, status)
	if status == 200 {
		c.Do("GET", "me", nil, 200)
	}
	return c
}

func (p person) refused(t *testing.T, s *testapi.Server) {
	t.Helper()
	s.Visitor().Do("POST", "sessions", map[string]any{"name": p.name, "password": p.password}, 401)
}

func audits(s *testapi.Server, action string) int {
	return testapi.Value[int](s, "SELECT count(*) FROM audit_event WHERE action=$1", action)
}

func TestCodesWorkOnce(t *testing.T) {
	s := testapi.New(t, testdb.New(t))
	p := person{"clock", rand.Text(), newSeed()}
	s.Account(p.name, p.fields())
	testdb.Exec(t, s.DB, "UPDATE account SET last_step=-1 WHERE name=$1", p.name)
	p.enter(t, s, -1, 200)
	earlier, used := code(t, p.seed, 0), code(t, p.seed, 1)
	p.present(t, s, used, 200)
	p.present(t, s, used, 401)
	p.present(t, s, earlier, 401)

	late := s.Visitor()
	late.Do("POST", "sessions", map[string]any{"name": p.name, "password": p.password}, 202)
	testdb.Exec(t, s.DB, "UPDATE login_challenge SET expires_at=now()")
	if out := late.Do("POST", "sessions/mfa", map[string]any{"code": "000000"}, 401); out["code"] != "challenge_expired" {
		t.Fatal(out)
	}
}

func TestLockIsRecordedOnceAndCanBeLifted(t *testing.T) {
	s := testapi.New(t, testdb.New(t))
	p := person{"forgetful", rand.Text(), newSeed()}
	s.Account(p.name, p.fields())
	id := testapi.Value[int64](s, "SELECT id FROM account WHERE name=$1", p.name)
	guess := s.Visitor()
	for _, name := range []string{p.name, "typed-secret"} {
		for i := range 7 {
			status := 401
			if i >= 5 {
				status = 429
			}
			guess.Do("POST", "sessions", map[string]any{"name": name, "password": "wrong"}, status)
		}
	}
	if got := testapi.Value[string](s, "SELECT string_agg(target,',' ORDER BY id) FROM audit_event WHERE action='login.lock'"); got != fmt.Sprint(id)+",unknown" {
		t.Fatal(got)
	}
	locked := "SELECT count(*) FROM audit_event WHERE audit_event::text LIKE '%typed-secret%'"
	if testapi.Value[int](s, locked) != 0 {
		t.Fatal("an unknown name was recorded")
	}
	if got := testapi.Get(s.Root.Do("GET", "admin/accounts", nil, 200), "items.1.locked"); got != "true" {
		t.Fatal(got)
	}
	s.Root.Do("DELETE", fmt.Sprintf("admin/accounts/%d/lock", id), nil, 200)
	p.enter(t, s, 1, 200)
}

func TestOwnFactors(t *testing.T) {
	s := testapi.New(t, testdb.New(t))
	p := person{"self", rand.Text(), newSeed()}
	c := s.Account(p.name, p.fields("security_admin"))
	used := code(t, p.seed, 1)
	other := p.present(t, s, used, 200)

	next := p
	next.password = rand.Text()
	change := func(password, code string) map[string]any {
		return map[string]any{"password": password, "code": code, "newPassword": next.password}
	}
	c.Do("PUT", "me/password", change("wrong", used), 422)
	c.Do("PUT", "me/password", change(p.password, used), 422)
	c.Do("PUT", "me/password", change(p.password, ""), 422)
	testdb.Exec(t, s.DB, "UPDATE account SET last_step=-1 WHERE name=$1", p.name)
	used = code(t, p.seed, 0)
	c.Do("PUT", "me/password", change(p.password, used), 200)
	c.Do("GET", "me", nil, 401)
	other.Do("GET", "me", nil, 401)
	p.refused(t, s)
	next.present(t, s, used, 401)
	c = next.enter(t, s, 1, 200)

	fresh := next
	fresh.seed = newSeed()
	bind := func(old, new string) map[string]any {
		return map[string]any{"password": next.password, "code": old, "totp": fresh.seed, "newCode": new}
	}
	testdb.Exec(t, s.DB, "UPDATE account SET last_step=-1 WHERE name=$1", p.name)
	if out := c.Do("PUT", "me/totp", bind(code(t, next.seed, 0), "000000"), 422); out["code"] != "new_code" {
		t.Fatal(out)
	}
	c.Do("PUT", "me/totp", bind("000000", code(t, fresh.seed, 0)), 422)
	c.Do("GET", "me", nil, 200)
	used = code(t, fresh.seed, 0)
	c.Do("PUT", "me/totp", bind(code(t, next.seed, 0), used), 200)
	c.Do("GET", "me", nil, 401)
	next.enter(t, s, 1, 401)
	fresh.present(t, s, used, 401)
	c = fresh.enter(t, s, 1, 200)

	// Guesses inside a session share the limit of the sign-in.
	for range 5 {
		c.Do("PUT", "me/password", change("wrong", ""), 422)
	}
	c.Do("PUT", "me/password", change("wrong", ""), 429)
	if audits(s, "account.password") != 1 || audits(s, "account.totp") != 1 || audits(s, "login.lock") != 1 {
		t.Fatal("unexpected audit")
	}
}

func TestAdministratorResets(t *testing.T) {
	s := testapi.New(t, testdb.New(t))
	p := person{"lost", rand.Text(), newSeed()}
	c := s.Account(p.name, p.fields("security_admin"))
	id := testapi.Value[int64](s, "SELECT id FROM account WHERE name=$1", p.name)
	path := fmt.Sprintf("admin/accounts/%d/credentials", id)
	pending := s.Visitor()
	pending.Do("POST", "sessions", map[string]any{"name": p.name, "password": p.password}, 202)

	next := person{p.name, rand.Text(), newSeed()}
	reset := map[string]any{"password": next.password, "totp": next.seed}
	c.Do("PUT", path, reset, 403)
	s.Root.Do("PUT", path, map[string]any{}, 422)
	s.Root.Do("PUT", path, map[string]any{"totp": p.seed}, 422)
	s.Root.Do("PUT", "admin/accounts/1/credentials", reset, 403)
	s.Root.Do("PUT", path, reset, 200)
	c.Do("GET", "me", nil, 401)
	pending.Do("POST", "sessions/mfa", map[string]any{"code": code(t, next.seed, 0)}, 401)
	p.refused(t, s)
	person{next.name, next.password, p.seed}.enter(t, s, 1, 401)
	next.enter(t, s, 0, 200)

	// A role still needs both factors.
	plain := s.Root.Create("admin/accounts", map[string]any{"name": "plain", "password": rand.Text()})
	access := map[string]any{"roles": []string{"system_admin"}, "memberships": []any{}, "enabled": true, "version": 2}
	s.Root.Do("PUT", fmt.Sprintf("admin/accounts/%d/credentials", plain), map[string]any{"password": rand.Text()}, 200)
	s.Root.Do("PUT", fmt.Sprintf("admin/accounts/%d", plain), access, 422)
	testdb.Exec(t, s.DB, "UPDATE account SET password_hash=NULL WHERE id=$1", plain)
	if out := s.Root.Do("PUT", fmt.Sprintf("admin/accounts/%d/credentials", plain), reset, 422); out["code"] != "external_identity" {
		t.Fatal(out)
	}
}

func TestRescueAfterLosingTheMasterKey(t *testing.T) {
	db := testdb.New(t)
	s := testapi.New(t, db)
	p := person{"root", rand.Text(), newSeed()}
	// The restarted service has another key and cannot read any TOTP key.
	t.Setenv("MASTER_KEY", base64.StdEncoding.EncodeToString([]byte(rand.Text() + rand.Text())[:32]))
	auth, err := identity.New(db)
	if err != nil {
		t.Fatal(err)
	}
	input := func(name string) *strings.Reader {
		data, _ := json.Marshal(map[string]string{"name": name, "password": p.password, "totp": p.seed})
		return strings.NewReader(string(data))
	}
	if err := auth.Rescue(t.Context(), input("nobody")); err != identity.Missing {
		t.Fatal(err)
	}
	if err := auth.Rescue(t.Context(), strings.NewReader(`{"name":"root","seed":"x"}`)); err != identity.Invalid {
		t.Fatal(err)
	}
	s.Root.Do("GET", "me", nil, 200)
	if err := auth.Rescue(t.Context(), input("root")); err != nil {
		t.Fatal(err)
	}
	s.Root.Do("GET", "me", nil, 401)
	p.enter(t, s.With(auth), 0, 200)
	if n := testapi.Value[int](s, "SELECT count(*) FROM audit_event WHERE actor='host' AND target='1'"); n != 2 {
		t.Fatal(n)
	}
}

func TestSlowIssuerHoldsNoConnection(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var s *testapi.Server
	var issuer *httptest.Server
	var nonce string
	var during func()
	b64 := base64.RawURLEncoding.EncodeToString
	issuer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n := s.DB.Stat().AcquiredConns(); n != 0 {
			t.Errorf("%d connections held during %s", n, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		var out any
		switch r.URL.Path {
		case "/token":
			during()
			claims, _ := json.Marshal(map[string]any{"iss": issuer.URL, "sub": "person", "aud": "pointer", "nonce": nonce, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()})
			signed := b64([]byte(`{"alg":"RS256","kid":"k"}`)) + "." + b64(claims)
			sum := sha256.Sum256([]byte(signed))
			signature, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
			out = map[string]any{"access_token": "a", "token_type": "Bearer", "id_token": signed + "." + b64(signature)}
		case "/keys":
			out = map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "k", "alg": "RS256", "use": "sig",
				"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}}}
		default:
			out = map[string]any{"issuer": issuer.URL, "authorization_endpoint": issuer.URL + "/authorize", "token_endpoint": issuer.URL + "/token",
				"jwks_uri": issuer.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}}
		}
		json.NewEncoder(w).Encode(out)
	}))
	defer issuer.Close()
	t.Setenv("OIDC_ISSUER", issuer.URL)
	t.Setenv("OIDC_CLIENT_ID", "pointer")
	t.Setenv("OIDC_CLIENT_SECRET", "synthetic")
	var mux *http.ServeMux
	s = testapi.New(t, testdb.New(t), func(m *http.ServeMux, _ *identity.Server) { mux = m })
	id := s.Root.Create("admin/accounts", map[string]any{"name": "sso", "subject": "person"})
	get := func(path string, cookies ...*http.Cookie) *http.Response {
		r := httptest.NewRequestWithContext(oidc.ClientContext(t.Context(), issuer.Client()), "GET", path, nil)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Result()
	}
	enter := func() int {
		start := get("/api/v1/oidc/start")
		to, err := url.Parse(start.Header.Get("Location"))
		if err != nil || start.StatusCode != 303 {
			t.Fatal(start.StatusCode, err)
		}
		nonce = to.Query().Get("nonce")
		return get("/api/v1/oidc/callback?code=c&state="+to.Query().Get("state"), start.Cookies()...).StatusCode
	}
	during = func() {}
	if status := enter(); status != 303 {
		t.Fatal(status)
	}
	during = func() {
		s.Root.Do("PUT", fmt.Sprintf("admin/accounts/%d", id), map[string]any{"roles": []string{}, "memberships": []any{}, "enabled": false, "version": 1}, 200)
	}
	if status := enter(); status != 401 {
		t.Fatal("a disabled account got in", status)
	}
}
