// Package testapi drives the real HTTP routes, sign-in and database in tests.
package testapi

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"
	"pointer/server/internal/identity"
	"pointer/server/internal/testdb"
)

const origin = "https://pointer.test"

type Server struct {
	t   *testing.T
	DB  *pgxpool.Pool
	mux *http.ServeMux
	// Root is the first system administrator.
	Root *Client
}

func New(t *testing.T, db *pgxpool.Pool, register ...func(*http.ServeMux, *identity.Server)) *Server {
	t.Helper()
	master := make([]byte, 32)
	rand.Read(master)
	t.Setenv("MASTER_KEY", base64.StdEncoding.EncodeToString(master))
	t.Setenv("PUBLIC_ORIGIN", origin)
	auth, err := identity.New(db)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{t: t, DB: db, mux: http.NewServeMux()}
	auth.Register(s.mux)
	for _, fn := range register {
		fn(s.mux, auth)
	}
	account := newAccount("root")
	body, _ := json.Marshal(account)
	if err := auth.Bootstrap(t.Context(), bytes.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	s.Root = s.login(account)
	return s
}

// With serves the same database by another instance, such as one that was
// restarted with other settings.
func (s *Server) With(auth *identity.Server) *Server {
	other := *s
	other.mux = http.NewServeMux()
	auth.Register(other.mux)
	return &other
}

func newAccount(name string) map[string]any {
	seed := make([]byte, 20)
	rand.Read(seed)
	return map[string]any{"name": name, "password": rand.Text(), "totp": base32.StdEncoding.EncodeToString(seed)}
}

// Account creates an account and signs it in. The fields are those of
// POST admin/accounts, such as roles and memberships.
func (s *Server) Account(name string, fields map[string]any) *Client {
	s.t.Helper()
	account := newAccount(name)
	for key, value := range fields {
		account[key] = value
	}
	s.Root.Do("POST", "admin/accounts", account, 200)
	return s.login(account)
}

// Member signs in an account with one team role.
func (s *Server) Member(name string, team int64, role string) *Client {
	s.t.Helper()
	return s.Account(name, map[string]any{"memberships": []any{map[string]any{"teamId": team, "role": role}}})
}

// Visitor has not signed in yet.
func (s *Server) Visitor() *Client {
	s.t.Helper()
	c := &Client{Server: s, cookies: map[string]string{}}
	c.Do("GET", "sessions/options", nil, 200)
	return c
}

func (s *Server) login(account map[string]any) *Client {
	s.t.Helper()
	c := s.Visitor()
	c.Do("POST", "sessions", map[string]any{"name": account["name"], "password": account["password"]}, 202)
	// A code of the ending step could arrive too late on a busy host.
	if left := 30*time.Second - time.Duration(time.Now().UnixNano()%int64(30*time.Second)); left < 2*time.Second {
		time.Sleep(left)
	}
	code, err := totp.GenerateCode(account["totp"].(string), time.Now())
	if err != nil {
		s.t.Fatal(err)
	}
	c.Do("POST", "sessions/mfa", map[string]any{"code": code}, 200)
	c.Do("GET", "me", nil, 200)
	return c
}

type Client struct {
	*Server
	cookies map[string]string
	csrf    string
}

// Upload is a request body that is not JSON. During runs when the server starts
// to read it.
type Upload struct {
	Type   string
	Body   []byte
	During func()
}

type body struct {
	io.Reader
	during func()
}

func (b *body) Read(p []byte) (int, error) {
	if b.during != nil {
		b.during()
		b.during = nil
	}
	return b.Reader.Read(p)
}

// Do sends one request and requires the given status. Extra headers follow as
// name and value pairs.
func (c *Client) Do(method, path string, data any, status int, headers ...string) map[string]any {
	c.t.Helper()
	upload, ok := data.(Upload)
	if !ok {
		upload.Type = "application/json"
		if data != nil {
			upload.Body, _ = json.Marshal(data)
		}
	}
	req := httptest.NewRequestWithContext(c.t.Context(), method, "/api/v1/"+path, &body{bytes.NewReader(upload.Body), upload.During})
	req.Header.Set("Content-Type", upload.Type)
	req.Header.Set("Origin", origin)
	req.Header.Set("X-CSRF-Token", c.csrf)
	for name, value := range c.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res := httptest.NewRecorder()
	c.mux.ServeHTTP(res, req)
	if res.Code != status {
		c.t.Fatalf("%s %s got %d, want %d: %.300s", method, path, res.Code, status, res.Body)
	}
	for _, cookie := range res.Result().Cookies() {
		c.cookies[cookie.Name] = cookie.Value
	}
	var out map[string]any
	if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	if csrf, ok := out["csrf"].(string); ok {
		c.csrf = csrf
	}
	return out
}

// DoRaw sends one request and returns raw headers and body without JSON decoding.
func (c *Client) DoRaw(method, path string, data any, status int, headers ...string) (http.Header, []byte) {
	c.t.Helper()
	upload, ok := data.(Upload)
	if !ok {
		upload.Type = "application/json"
		if data != nil {
			upload.Body, _ = json.Marshal(data)
		}
	}
	req := httptest.NewRequestWithContext(c.t.Context(), method, "/api/v1/"+path, &body{bytes.NewReader(upload.Body), upload.During})
	req.Header.Set("Content-Type", upload.Type)
	req.Header.Set("Origin", origin)
	req.Header.Set("X-CSRF-Token", c.csrf)
	for name, value := range c.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res := httptest.NewRecorder()
	c.mux.ServeHTTP(res, req)
	if res.Code != status {
		c.t.Fatalf("%s %s got %d, want %d: %.300s", method, path, res.Code, status, res.Body)
	}
	for _, cookie := range res.Result().Cookies() {
		c.cookies[cookie.Name] = cookie.Value
	}
	return res.Header().Clone(), res.Body.Bytes()
}

// Create posts an object and returns its new id.
func (c *Client) Create(path string, body any) int64 {
	c.t.Helper()
	return int64(c.Do("POST", path, body, 200)["id"].(float64))
}

// Start posts work with a fresh Idempotency-Key and returns the job id.
func (c *Client) Start(path string, body any) int64 {
	c.t.Helper()
	return int64(c.Do("POST", path, body, 202, "Idempotency-Key", rand.Text())["jobId"].(float64))
}

// Get reads a value by path, such as "items.0.name", as text.
func Get(value any, path string) string {
	for key := range strings.SplitSeq(path, ".") {
		switch v := value.(type) {
		case map[string]any:
			value = v[key]
		case []any:
			var i int
			if _, err := fmt.Sscan(key, &i); err != nil || i >= len(v) {
				return "missing"
			}
			value = v[i]
		default:
			return "missing"
		}
	}
	return fmt.Sprint(value)
}

// Value reads one value from the database.
func Value[T any](s *Server, query string, args ...any) T {
	s.t.Helper()
	return testdb.Value[T](s.t, s.DB, query, args...)
}
