package identity

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"pointer/server/internal/platform"
)

// Problem is an error whose text is safe to show to the caller.
type Problem struct {
	Status        int
	Code, Message string
}

func (p Problem) Error() string { return p.Code }

var (
	Invalid      = Problem{422, "invalid", "請檢查輸入內容。"}
	unauthorized = Problem{401, "unauthorized", "驗證失敗，請重新登入。"}
	Forbidden    = Problem{403, "forbidden", "沒有操作權限。"}
	Missing      = Problem{404, "not_found", "找不到項目。"}
	Conflict     = Problem{409, "conflict", "資料重複或已異動，請重新載入。"}
	limited      = Problem{429, "limited", "嘗試次數過多，請稍後再試。"}
	expired      = Problem{401, "challenge_expired", "驗證已逾時，請重新輸入帳號與密碼。"}
	mismatch     = Problem{422, "credentials", "目前的密碼或驗證碼不正確。"}
	newCode      = Problem{422, "new_code", "新驗證器的驗證碼不正確，請核對金鑰與時間。"}
	external     = Problem{422, "external_identity", "企業帳號的密碼與驗證器由身分服務管理。"}
	unavailable  = Problem{503, "unavailable", "服務暫時無法使用。"}
)

// Call is one request inside its transaction. Other modules receive it only
// after the access rule given to Route has been checked. A Slow action starts
// without a transaction and Tx is nil until it calls Transact.
type Call struct {
	context.Context
	*Server
	Tx        pgx.Tx
	Req       *http.Request
	AccountID int64
	Status    int
	access    string
	name      string
	roles     []string
	csrf      string
	actor     string
	cookies   []*http.Cookie
	location  string
	wire      *http.ResponseController
	acquire   time.Duration
}

// Action answers one request. See Call.Transact for its commit rule.
type Action func(*Call) (any, error)

// Attachment is a raw binary or text file response returned by an Action.
type Attachment struct {
	ContentType string
	Filename    string
	Body        []byte
}

func sanitizeFilename(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		ch := name[i]
		if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-' {
			b.WriteByte(ch)
		} else {
			b.WriteByte('-')
		}
	}
	clean := strings.TrimLeft(b.String(), ".-")
	if clean == "" {
		return "report"
	}
	return clean
}

const bodyLimit = 32 << 10

// Route registers an endpoint below /api/v1/. Access is public, login, cd,
// ingest, agent, member, system, security or admin, where admin accepts either
// company role. Limit bounds the request body in bytes.
func (s *Server) Route(m *http.ServeMux, method, path, access string, limit int64, fn Action) {
	s.route(m, method, path, access, limit, 12*time.Second, func(c *Call) (any, error) { return c.Transact(fn) })
}

// PreparedUpload checks access before reading a large POST. Preparation gets
// only the request, with no transaction open. The returned action must recheck
// resource permissions in the write transaction, including on replay.
func (s *Server) PreparedUpload(m *http.ServeMux, path, access string, limit int64, check Action, prepare func(*http.Request) (Action, error)) {
	s.route(m, "POST", path, access, limit, 12*time.Second, func(c *Call) (any, error) {
		if denied, err := c.Transact(check); err != nil || denied != nil {
			return denied, err
		}
		write, err := prepare(c.Req)
		if err != nil {
			return nil, err
		}
		return c.Transact(write)
	})
}

// slow registers an action that waits for others. It runs after the caller was
// checked but holds no connection and no lock, so the account can be signed out
// or disabled meanwhile. Transact checks the caller again before anything is
// written.
func (s *Server) slow(m *http.ServeMux, method, path, access string, limit int64, wait time.Duration, fn Action) {
	s.route(m, method, path, access, limit, wait, func(c *Call) (any, error) {
		if access != "public" {
			if _, err := c.Transact(func(*Call) (any, error) { return nil, nil }); err != nil {
				return nil, err
			}
		}
		return fn(c)
	})
}

// Upload registers a POST whose body may be large and arrive slowly. The caller
// is checked before the body is read. The action reads it without a transaction
// and then stores the outcome through Transact.
func (s *Server) Upload(m *http.ServeMux, path, access string, limit int64, wait time.Duration, fn Action) {
	s.slow(m, "POST", path, access, limit, wait, func(c *Call) (any, error) {
		// The server closes ordinary requests much earlier. Tests have no connection.
		if err := errors.Join(c.wire.SetReadDeadline(time.Now().Add(wait)), c.wire.SetWriteDeadline(time.Now().Add(wait+time.Minute))); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return nil, err
		}
		return fn(c)
	})
}

func (s *Server) route(m *http.ServeMux, method, path, access string, limit int64, wait time.Duration, fn Action) {
	m.HandleFunc(method+" /api/v1/"+path, func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), wait)
		defer cancel()
		c := &Call{Context: ctx, Server: s, Req: r.WithContext(ctx), Status: 200, access: access, wire: http.NewResponseController(w)}
		c.Req.Body = http.MaxBytesReader(w, r.Body, limit)
		body, err := c.execute(fn)
		if s.loadTiming && c.acquire > 0 {
			w.Header().Set("Server-Timing", fmt.Sprintf("pool;dur=%.3f", float64(c.acquire)/float64(time.Millisecond)))
		}
		if err != nil {
			p := classify(err)
			platform.Fault(w, err)
			var r refusal
			errors.As(err, &r)
			platform.Refuse(w, p.Status, p.Code, p.Message, r.reason, r.params)
			return
		}
		for _, cookie := range c.cookies {
			http.SetCookie(w, cookie)
		}
		if p, ok := body.(Problem); ok {
			platform.Error(w, p.Status, p.Code, p.Message)
		} else if att, ok := body.(Attachment); ok {
			w.Header().Set("Content-Type", att.ContentType)
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, sanitizeFilename(att.Filename)))
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(c.Status)
			_, _ = w.Write(att.Body)
		} else if c.location != "" && c.Status == http.StatusOK {
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, c.location, http.StatusSeeOther)
		} else {
			if c.location != "" {
				w.Header().Set("Location", c.location)
			}
			platform.JSON(w, c.Status, body)
		}
	})
}

func (s *Server) Register(m *http.ServeMux) {
	route := func(method, path, access string, fn Action) { s.Route(m, method, path, access, bodyLimit, fn) }
	route("GET", "sessions/options", "public", options)
	route("POST", "sessions", "login", login)
	route("POST", "sessions/mfa", "login", mfa)
	route("DELETE", "sessions/current", "member", logout)
	s.slow(m, "GET", "oidc/start", "public", bodyLimit, 12*time.Second, oidcStart)
	s.slow(m, "GET", "oidc/callback", "public", bodyLimit, 12*time.Second, oidcCallback)
	route("GET", "me", "member", me)
	route("PUT", "me/password", "member", changePassword)
	route("PUT", "me/totp", "member", changeTOTP)
	route("GET", "public/references", "member", references)
	route("GET", "admin/accounts", "system", accounts)
	route("POST", "admin/accounts", "system", createAccount)
	route("PUT", "admin/accounts/{id}", "system", updateAccount)
	route("DELETE", "admin/accounts/{id}/sessions", "system", forceLogout)
	route("PUT", "admin/accounts/{id}/credentials", "system", resetAccount)
	route("DELETE", "admin/accounts/{id}/lock", "system", unlock)
	route("GET", "admin/audit", "system", auditLog)
	route("GET", "teams", "member", teams)
	route("POST", "teams", "system", createTeam)
	route("GET", "projects", "member", projects)
	route("POST", "projects", "member", createProject)
	route("GET", "projects/{id}", "member", project)
	route("GET", "services", "member", services)
	route("POST", "services", "member", createService)
	route("GET", "services/{id}", "member", service)
	route("GET", "services/{id}/grants", "member", grants)
	route("PUT", "services/{id}/grants", "member", setGrants)
	route("GET", "admin/credentials", "system", integrations)
	route("POST", "admin/credentials", "system", createIntegration)
	route("PUT", "admin/credentials/{id}", "system", rotateIntegration)
	route("DELETE", "admin/credentials/{id}", "system", revokeIntegration)
	route("POST", "services/{id}/deployment-access", "cd", checkDeployment)
	route("GET", "services/{id}/ingest-tokens", "member", ingestTokens)
	route("POST", "services/{id}/ingest-tokens", "member", createIngestToken)
	route("POST", "services/{id}/ingest-tokens/{tokenId}/rotate", "member", rotateIngestToken)
	route("DELETE", "services/{id}/ingest-tokens/{tokenId}", "member", revokeIngestToken)
	route("GET", "jobs/{id}", "member", job)
}

func (c *Call) execute(fn Action) (any, error) {
	if c.Req.Method != http.MethodGet && c.Req.Method != http.MethodHead && c.access != "cd" && c.access != "ingest" && c.access != "agent" {
		if c.Req.Header.Get("Origin") != c.origin {
			return nil, Forbidden
		}
		if c.access == "login" && !c.validCSRF(c.cookie(formCookie)) {
			return nil, Forbidden
		}
	}
	if c.Req.PathValue("id") != "" && c.ID() < 1 {
		return nil, Missing
	}
	return fn(c)
}

// Transact checks the caller and runs fn in one transaction. A returned error
// rolls back. Returning a Problem as the response commits an intentional
// denial, e.g. a failed login attempt or a CD audit event.
func (c *Call) Transact(fn Action) (any, error) {
	// Measure acquisition separately from BEGIN and the transaction itself.
	start := time.Now()
	conn, err := c.db.Acquire(c)
	c.acquire += time.Since(start)
	if err != nil {
		return nil, err
	}
	defer conn.Release()
	tx, err := conn.Begin(c)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(c)
	c.Tx = tx
	defer func() { c.Tx = nil }()
	switch access := c.access; access {
	case "public", "login", "cd", "ingest", "agent":
	case "member", "system", "security", "admin":
		if err := c.authenticate(); err != nil {
			return nil, err
		}
		if access == "system" && !c.Has("system_admin") || access == "security" && !c.Has("security_admin") ||
			access == "admin" && len(c.roles) == 0 {
			return nil, Forbidden
		}
	default:
		return nil, Forbidden
	}
	body, err := fn(c)
	if err != nil {
		return nil, err
	}
	return body, tx.Commit(c)
}

func classify(err error) Problem {
	var p Problem
	var dbErr *pgconn.PgError
	var large *http.MaxBytesError
	switch {
	case errors.As(err, &p):
		return p
	case errors.As(err, &large):
		return Problem{413, "too_large", "請求過大。"}
	case errors.Is(err, pgx.ErrNoRows):
		return Missing
	case errors.As(err, &dbErr):
		switch dbErr.Code {
		case "23505", "40001", "40P01":
			return Conflict
		case "23503", "23514", "22003":
			return Invalid
		}
	}
	// The caller learns nothing about the cause.
	return unavailable
}

func (c *Call) Read(dst any) error {
	decoder := json.NewDecoder(c.Req.Body)
	decoder.DisallowUnknownFields()
	err := decoder.Decode(dst)
	if err == nil {
		err = decoder.Decode(new(any))
		if err == io.EOF {
			return nil
		}
	}
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		return err
	}
	return Invalid
}

func (c *Call) ID() int64 {
	id, err := strconv.ParseInt(c.Req.PathValue("id"), 10, 64)
	if err != nil {
		return 0
	}
	return id
}
func (c *Call) Has(role string) bool { return slices.Contains(c.roles, role) }
func (c *Call) validCSRF(expected string) bool {
	return expected != "" && subtle.ConstantTimeCompare([]byte(expected), []byte(c.Req.Header.Get("X-CSRF-Token"))) == 1
}
func (c *Call) Audit(action, target, result string) error {
	_, err := c.Tx.Exec(c, "INSERT INTO audit_event(actor,action,target,result) VALUES($1,$2,$3,$4)", c.actor, action, target, result)
	return err
}
func (c *Call) Changed(action string, id int64) (any, error) {
	return map[string]int64{"id": id}, c.Audit(action, fmt.Sprint(id), "success")
}
func (c *Call) Row(query string, args ...any) pgx.Row { return c.Tx.QueryRow(c, query, args...) }

// ValidAddress accepts one plain mail address without a display name.
func ValidAddress(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s && len(s) <= 254 && !strings.ContainsAny(s, "\r\n<> ")
}

func ValidName(s string) bool {
	return len(s) > 0 && len(s) <= 160 && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\x00\r\n\t")
}

// Only static SELECTs from handlers are interpolated. They return authorized
// (id, item) rows. Both count and cursor operate on this same result.
func (c *Call) Page(selectSQL string, args ...any) (any, error) {
	q := c.Req.URL.Query()
	cursor, limit := int64(0), int64(50)
	var err error
	if q.Has("cursor") {
		cursor, err = strconv.ParseInt(q.Get("cursor"), 10, 64)
		if err != nil || cursor < 0 {
			return nil, Invalid
		}
	}
	if q.Has("limit") {
		limit, err = strconv.ParseInt(q.Get("limit"), 10, 64)
		if err != nil || limit < 1 || limit > 100 {
			return nil, Invalid
		}
	}
	query := fmt.Sprintf(`WITH visible(id,item) AS (%s), batch AS (
  SELECT * FROM visible WHERE id>$%d ORDER BY id LIMIT $%d
 ) SELECT jsonb_build_object(
  'total',(SELECT count(*) FROM visible),
  'items',coalesce(jsonb_agg(item ORDER BY id),'[]'),
  'nextCursor',CASE WHEN (SELECT max(id) FROM visible)>max(id) THEN max(id)::text END)
 FROM batch`, selectSQL, len(args)+1, len(args)+2)
	var data json.RawMessage
	err = c.Row(query, append(args, cursor, limit)...).Scan(&data)
	return data, err
}

// Ordered pages in an order that the ids query chooses. That query returns
// authorized rows with an id and a place that counts from 1. Further columns
// reach the item query through batch. The cursor is the last place shown, so
// rows may shift while the data changes between pages.
func (c *Call) Ordered(ids, item string, args ...any) (any, error) {
	q := c.Req.URL.Query()
	cursor, limit := int64(0), int64(50)
	var err error
	if q.Has("cursor") {
		if cursor, err = strconv.ParseInt(q.Get("cursor"), 10, 64); err != nil || cursor < 0 {
			return nil, Invalid
		}
	}
	if q.Has("limit") {
		if limit, err = strconv.ParseInt(q.Get("limit"), 10, 64); err != nil || limit < 1 || limit > 100 {
			return nil, Invalid
		}
	}
	query := fmt.Sprintf(`WITH visible AS MATERIALIZED (%s), batch AS (
  SELECT * FROM visible WHERE place>$%d ORDER BY place LIMIT $%d
 ) SELECT jsonb_build_object(
  'total',(SELECT count(*) FROM visible),
  'items',(SELECT coalesce(jsonb_agg(i.item ORDER BY batch.place),'[]') FROM batch CROSS JOIN LATERAL (%s) i(item)),
  'nextCursor',(SELECT max(place)::text FROM batch HAVING max(place)<(SELECT max(place) FROM visible)))`,
		ids, len(args)+1, len(args)+2, item)
	var data json.RawMessage
	err = c.Row(query, append(args, cursor, limit)...).Scan(&data)
	return data, err
}

// Filter is an ids query that grows by the conditions a reader asks for. What
// nobody asks for costs nothing, so the plain list stays quick.
type Filter struct {
	Query string
	Args  []any
	c     *Call
}

func (c *Call) Filter(query string, args ...any) *Filter {
	return &Filter{Query: query, Args: args, c: c}
}

// Add applies a static condition when the request has that parameter. $? in
// the condition stands for its value, which is always text.
func (f *Filter) Add(name, condition string) {
	value := strings.TrimSpace(f.c.Req.URL.Query().Get(name))
	if value == "" {
		return
	}
	f.Args = append(f.Args, value)
	f.Query += " AND " + strings.ReplaceAll(condition, "$?", fmt.Sprintf("$%d::text", len(f.Args)))
}

// Newest pages by descending id. The ids query returns authorized rows as (id)
// and is the only part evaluated beyond the current batch. The item query
// renders one row of that batch, batch.id. Both are static SQL from handlers.
func (c *Call) Newest(ids, item string, args ...any) (any, error) {
	q := c.Req.URL.Query()
	cursor, limit := int64(math.MaxInt64), int64(50)
	var err error
	if q.Has("cursor") {
		if cursor, err = strconv.ParseInt(q.Get("cursor"), 10, 64); err != nil || cursor < 1 {
			return nil, Invalid
		}
	}
	if q.Has("limit") {
		if limit, err = strconv.ParseInt(q.Get("limit"), 10, 64); err != nil || limit < 1 || limit > 100 {
			return nil, Invalid
		}
	}
	query := fmt.Sprintf(`WITH visible(id) AS (%s), batch AS (
  SELECT id FROM visible WHERE id<$%d ORDER BY id DESC LIMIT $%d
 ) SELECT jsonb_build_object(
  'total',(SELECT count(*) FROM visible),
  'items',(SELECT coalesce(jsonb_agg(i.item ORDER BY batch.id DESC),'[]') FROM batch CROSS JOIN LATERAL (%s) i(item)),
  'nextCursor',(SELECT min(id)::text FROM batch HAVING min(id)>(SELECT min(id) FROM visible)))`,
		ids, len(args)+1, len(args)+2, item)
	var data json.RawMessage
	err = c.Row(query, append(args, cursor, limit)...).Scan(&data)
	return data, err
}

// Latest pages by descending time and then id. The ids query returns authorized
// rows as (id, at), where at is never null. The item query works as in Newest.
// PostgreSQL plans the total and the batch apart, so an index can end the
// batch early. A search has to find every row first, so it runs only once.
func (c *Call) Latest(ids, item string, args ...any) (any, error) {
	q := c.Req.URL.Query()
	limit, after, once := int64(50), "true", "NOT MATERIALIZED"
	if q.Get("q") != "" || q.Get("watchlist") != "" {
		once = "MATERIALIZED"
	}
	var err error
	if q.Has("limit") {
		if limit, err = strconv.ParseInt(q.Get("limit"), 10, 64); err != nil || limit < 1 || limit > 100 {
			return nil, Invalid
		}
	}
	args = append(args, limit)
	last := len(args)
	if q.Has("cursor") {
		var at, id int64
		if n, err := fmt.Sscanf(q.Get("cursor"), "%d_%d", &at, &id); err != nil || n != 2 || id < 1 {
			return nil, Invalid
		}
		// Microseconds are the precision of the database, so equal times stay equal.
		after = fmt.Sprintf("(at,id)<(to_timestamp(0)+$%d*interval '1 microsecond',$%d)", last+1, last+2)
		args = append(args, at, id)
	}
	query := fmt.Sprintf(`WITH visible(id,at) AS %[5]s (%[1]s), batch AS MATERIALIZED (
  SELECT id,at FROM visible WHERE %[2]s ORDER BY at DESC,id DESC LIMIT $%[3]d+1
 ), shown AS (SELECT * FROM batch ORDER BY at DESC,id DESC LIMIT $%[3]d) SELECT jsonb_build_object(
  'total',(SELECT count(*) FROM visible),
  'items',(SELECT coalesce(jsonb_agg(i.item ORDER BY batch.at DESC,batch.id DESC),'[]') FROM shown batch CROSS JOIN LATERAL (%[4]s) i(item)),
  'nextCursor',(SELECT (extract(epoch FROM at)*1000000)::bigint||'_'||id FROM shown WHERE (SELECT count(*) FROM batch)>$%[3]d ORDER BY at,id LIMIT 1))`,
		ids, after, last, item, once)
	var data json.RawMessage
	err = c.Row(query, args...).Scan(&data)
	return data, err
}
