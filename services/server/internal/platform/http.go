package platform

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"runtime/debug"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func JSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

func Error(w http.ResponseWriter, status int, code, message string) {
	id := w.Header().Get(requestID)
	if id == "" {
		id = rand.Text()
	}
	JSON(w, status, map[string]string{"code": code, "message": message, "requestId": id})
}

const requestID = "X-Request-Id"

// The number reaches the log, so nothing but a plain token is taken over.
var plainID = regexp.MustCompile(`^[A-Za-z0-9]{16,64}$`)

type record struct {
	http.ResponseWriter
	status          int
	class, sqlstate string
}

func (r *record) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

// Unwrap lets http.ResponseController set the deadlines of uploads.
func (r *record) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// Observe numbers every request, so that what a user reports can be found in
// the log. The line names the route, never the path, query or content.
func Observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(requestID)
		if !plainID.MatchString(id) {
			id = rand.Text()
		}
		w.Header().Set(requestID, id)
		rec := &record{ResponseWriter: w, status: http.StatusOK, class: "none", sqlstate: "none"}
		start := time.Now()
		defer func() {
			// net/http would log the panic value, which may carry content.
			if p := recover(); p != nil {
				if p == http.ErrAbortHandler {
					panic(p)
				}
				Error(rec, http.StatusInternalServerError, "unavailable", "服務暫時無法使用。")
				rec.class = fmt.Sprintf("panic:%T", p)
				log.Printf("panic id=%s\n%s", id, debug.Stack())
			}
			if rec.status >= 500 {
				_, route, _ := strings.Cut(r.Pattern, " ")
				log.Printf("request failed id=%s method=%s route=%q status=%d ms=%d class=%s sqlstate=%s",
					id, r.Method, route, rec.status, time.Since(start).Milliseconds(), rec.class, rec.sqlstate)
			}
		}()
		next.ServeHTTP(rec, r)
	})
}

// Fault notes the cause for the log line of Observe. The text of an error may
// carry values, so only its type and SQLSTATE are kept.
func Fault(w http.ResponseWriter, err error) {
	rec, ok := w.(*record)
	if !ok {
		return
	}
	root := err
	for next := errors.Unwrap(root); next != nil; next = errors.Unwrap(root) {
		root = next
	}
	rec.class = fmt.Sprintf("%T", root)
	var dbErr *pgconn.PgError
	if errors.As(err, &dbErr) {
		rec.sqlstate = dbErr.Code
	}
}

// schema is the newest migration that this build relies on.
const schema = "15"

func Ready(ctx context.Context, db *pgxpool.Pool) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var ready bool
	err := db.QueryRow(ctx, `SELECT EXISTS(SELECT FROM flyway_schema_history
   WHERE version=$1 AND success) AND NOT EXISTS(SELECT FROM flyway_schema_history WHERE NOT success)`, schema).Scan(&ready)
	return err == nil && ready
}

func Routes(db *pgxpool.Pool, version string) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health/live", func(w http.ResponseWriter, r *http.Request) {
		JSON(w, 200, map[string]string{"status": "live"})
	})
	check := func(w http.ResponseWriter, r *http.Request) {
		if !Ready(r.Context(), db) {
			Error(w, 503, "not_ready", "服務尚未就緒，請稍後重試。")
			return
		}
		body := map[string]string{"status": "ready"}
		if r.URL.Path == "/api/v1/status" {
			body["version"] = version
		}
		JSON(w, 200, body)
	}
	mux.HandleFunc("GET /health/ready", check)
	mux.HandleFunc("GET /api/v1/status", check)
	return mux
}
