package identity

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"pointer/server/internal/platform"
)

type problem struct {
	status        int
	code, message string
}

func (p problem) Error() string { return p.code }

var (
	invalid      = problem{422, "invalid", "請檢查輸入內容。"}
	unauthorized = problem{401, "unauthorized", "驗證失敗，請重新登入。"}
	forbidden    = problem{403, "forbidden", "沒有操作權限。"}
	missing      = problem{404, "not_found", "找不到項目。"}
	conflict     = problem{409, "conflict", "資料重複或已異動，請重新載入。"}
	limited      = problem{429, "limited", "嘗試次數過多，請稍後再試。"}
	unavailable  = problem{503, "unavailable", "服務暫時無法使用。"}
)

type call struct {
	context.Context
	*Server
	tx        pgx.Tx
	req       *http.Request
	accountID int64
	name      string
	roles     []string
	csrf      string
	actor     string
	cookies   []*http.Cookie
	location  string
	status    int
}

type action func(*call) (any, error)

func (s *Server) Register(m *http.ServeMux) {
	route := func(method, path, access string, fn action) {
		m.HandleFunc(method+" /api/v1/"+path, func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
			defer cancel()
			c := &call{Context: ctx, Server: s, req: r.WithContext(ctx), status: 200}
			c.req.Body = http.MaxBytesReader(w, r.Body, 32<<10)
			body, err := c.execute(access, fn)
			if err != nil {
				p := classify(err)
				platform.Error(w, p.status, p.code, p.message)
				return
			}
			for _, cookie := range c.cookies {
				http.SetCookie(w, cookie)
			}
			if p, ok := body.(problem); ok {
				platform.Error(w, p.status, p.code, p.message)
			} else if c.location != "" {
				w.Header().Set("Cache-Control", "no-store")
				http.Redirect(w, r, c.location, http.StatusSeeOther)
			} else {
				platform.JSON(w, c.status, body)
			}
		})
	}
	route("GET", "sessions/options", "public", options)
	route("POST", "sessions", "login", login)
	route("POST", "sessions/mfa", "login", mfa)
	route("DELETE", "sessions/current", "member", logout)
	route("GET", "oidc/start", "public", oidcStart)
	route("GET", "oidc/callback", "public", oidcCallback)
	route("GET", "me", "member", me)
	route("GET", "public/references", "member", references)
	route("GET", "admin/accounts", "system", accounts)
	route("POST", "admin/accounts", "system", createAccount)
	route("PUT", "admin/accounts/{id}", "system", updateAccount)
	route("DELETE", "admin/accounts/{id}/sessions", "system", forceLogout)
	route("GET", "admin/audit", "system", auditLog)
	route("GET", "teams", "member", teams)
	route("POST", "teams", "system", createTeam)
	route("GET", "projects", "member", projects)
	route("POST", "projects", "member", createProject)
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
}

// A returned error rolls back. Returning a problem as the response commits
// an intentional denial, e.g. a failed login attempt or a CD audit event.
func (c *call) execute(access string, fn action) (any, error) {
	if c.req.Method != http.MethodGet && c.req.Method != http.MethodHead && access != "cd" {
		if c.req.Header.Get("Origin") != c.origin {
			return nil, forbidden
		}
		if access == "login" && !c.validCSRF(c.cookie(formCookie)) {
			return nil, forbidden
		}
	}
	if c.req.PathValue("id") != "" && c.id() < 1 {
		return nil, missing
	}
	tx, err := c.db.Begin(c)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(c)
	c.tx = tx
	switch access {
	case "public", "login", "cd":
	case "member", "system":
		if err := c.authenticate(); err != nil {
			return nil, err
		}
		if access == "system" && !c.has("system_admin") {
			return nil, forbidden
		}
	default:
		return nil, forbidden
	}
	body, err := fn(c)
	if err != nil {
		return nil, err
	}
	return body, tx.Commit(c)
}

func classify(err error) problem {
	var p problem
	var dbErr *pgconn.PgError
	var large *http.MaxBytesError
	switch {
	case errors.As(err, &p):
		return p
	case errors.As(err, &large):
		return problem{413, "too_large", "請求過大。"}
	case errors.Is(err, pgx.ErrNoRows):
		return missing
	case errors.As(err, &dbErr):
		switch dbErr.Code {
		case "23505", "40001", "40P01":
			return conflict
		case "23503", "23514", "22003":
			return invalid
		}
	}
	return unavailable
}
func (c *call) read(dst any) error {
	decoder := json.NewDecoder(c.req.Body)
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
	return invalid
}

func (c *call) id() int64 {
	id, err := strconv.ParseInt(c.req.PathValue("id"), 10, 64)
	if err != nil {
		return 0
	}
	return id
}
func (c *call) has(role string) bool { return slices.Contains(c.roles, role) }
func (c *call) validCSRF(expected string) bool {
	return expected != "" && subtle.ConstantTimeCompare([]byte(expected), []byte(c.req.Header.Get("X-CSRF-Token"))) == 1
}
func (c *call) audit(action, target, result string) error {
	_, err := c.tx.Exec(c, "INSERT INTO audit_event(actor,action,target,result) VALUES($1,$2,$3,$4)", c.actor, action, target, result)
	return err
}
func (c *call) changed(action string, id int64) (any, error) {
	return map[string]int64{"id": id}, c.audit(action, fmt.Sprint(id), "success")
}
func (c *call) row(query string, args ...any) pgx.Row { return c.tx.QueryRow(c, query, args...) }

func validName(s string) bool {
	return len(s) > 0 && len(s) <= 160 && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\x00\r\n\t")
}

// Only static SELECTs from handlers are interpolated. They return authorized
// (id, item) rows. Both count and cursor operate on this same result.
func (c *call) page(selectSQL string, args ...any) (any, error) {
	q := c.req.URL.Query()
	cursor, limit := int64(0), int64(50)
	var err error
	if q.Has("cursor") {
		cursor, err = strconv.ParseInt(q.Get("cursor"), 10, 64)
		if err != nil || cursor < 0 {
			return nil, invalid
		}
	}
	if q.Has("limit") {
		limit, err = strconv.ParseInt(q.Get("limit"), 10, 64)
		if err != nil || limit < 1 || limit > 100 {
			return nil, invalid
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
	err = c.row(query, append(args, cursor, limit)...).Scan(&data)
	return data, err
}
