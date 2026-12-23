package platform

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func JSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

func Error(w http.ResponseWriter, status int, code, message string) {
	JSON(w, status, map[string]string{"code": code, "message": message, "requestId": rand.Text()})
}

func Ready(ctx context.Context, db *pgxpool.Pool) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var ready bool
	err := db.QueryRow(ctx, `SELECT EXISTS(SELECT FROM flyway_schema_history
   WHERE version='2' AND success) AND NOT EXISTS(SELECT FROM flyway_schema_history WHERE NOT success)
   AND to_regclass('worker_heartbeat') IS NOT NULL AND to_regclass('web_session') IS NOT NULL`).Scan(&ready)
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
