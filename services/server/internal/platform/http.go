package platform

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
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
	Refuse(w, status, code, message, "", nil)
}

// Refuse also names the exact reason when the code covers several, together
// with the values that its message mentions.
func Refuse(w http.ResponseWriter, status int, code, message, reason string, params map[string]any) {
	id := w.Header().Get(requestID)
	if id == "" {
		id = rand.Text()
	}
	body := map[string]any{"code": code, "message": message, "requestId": id}
	if reason != "" {
		body["reason"] = reason
	}
	if len(params) > 0 {
		body["params"] = params
	}
	JSON(w, status, body)
}

// Fill puts the values of params into a message, where {name} marks their place.
func Fill(message string, params map[string]any) string {
	var pairs []string
	for name, value := range params {
		if list, ok := value.([]string); ok {
			value = strings.Join(list, "、")
		}
		pairs = append(pairs, "{"+name+"}", fmt.Sprint(value))
	}
	return strings.NewReplacer(pairs...).Replace(message)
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

var gzipPool = sync.Pool{
	New: func() any { return gzip.NewWriter(io.Discard) },
}

type gzipWriter struct {
	http.ResponseWriter
	gz          *gzip.Writer
	wroteHeader bool
	compress    bool
}

func compressible(ct string) bool {
	ct = strings.ToLower(ct)
	return strings.Contains(ct, "application/json") ||
		strings.Contains(ct, "+json") ||
		strings.HasPrefix(ct, "text/")
}

func (g *gzipWriter) WriteHeader(status int) {
	if g.wroteHeader {
		return
	}
	g.wroteHeader = true
	h := g.Header()
	if status != http.StatusNoContent && status != http.StatusNotModified &&
		h.Get("Content-Encoding") == "" && compressible(h.Get("Content-Type")) {
		g.compress = true
		h.Set("Content-Encoding", "gzip")
		h.Add("Vary", "Accept-Encoding")
		h.Del("Content-Length")
	}
	g.ResponseWriter.WriteHeader(status)
}

func (g *gzipWriter) Write(p []byte) (int, error) {
	if !g.wroteHeader {
		g.WriteHeader(http.StatusOK)
	}
	if !g.compress {
		return g.ResponseWriter.Write(p)
	}
	if g.gz == nil {
		w := gzipPool.Get().(*gzip.Writer)
		w.Reset(g.ResponseWriter)
		g.gz = w
	}
	return g.gz.Write(p)
}

func (g *gzipWriter) Close() {
	if g.gz != nil {
		_ = g.gz.Close()
		g.gz.Reset(io.Discard)
		gzipPool.Put(g.gz)
		g.gz = nil
	}
}

func (g *gzipWriter) Unwrap() http.ResponseWriter { return g.ResponseWriter }

// Observe numbers every request, so that what a user reports can be found in
// the log. The line names the route, never the path, query or content.
func Observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(requestID)
		if !plainID.MatchString(id) {
			id = rand.Text()
		}
		w.Header().Set(requestID, id)
		var out http.ResponseWriter = w
		var gw *gzipWriter
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") && r.Method != http.MethodHead {
			gw = &gzipWriter{ResponseWriter: w}
			out = gw
		}
		rec := &record{ResponseWriter: out, status: http.StatusOK, class: "none", sqlstate: "none"}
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
			if gw != nil {
				gw.Close()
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
const schema = "32"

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
