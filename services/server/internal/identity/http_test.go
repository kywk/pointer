package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"pointer/server/internal/platform"
)

func TestUnavailableRouteIsLogged(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	db, err := pgxpool.New(context.Background(), "postgres://nobody@127.0.0.1:1/none?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := testServer(t)
	s.db = db
	mux := http.NewServeMux()
	s.Register(mux)
	w := httptest.NewRecorder()
	platform.Observe(mux).ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/sessions/options?q=private-value", nil))
	var body struct{ RequestID string }
	json.Unmarshal(w.Body.Bytes(), &body)
	line := logged.String()
	if w.Code != 503 || body.RequestID == "" || !strings.Contains(line, "id="+body.RequestID+" ") ||
		!strings.Contains(line, `route="/api/v1/sessions/options"`) || strings.Contains(line, "class=none") || strings.Contains(line, "private-value") {
		t.Fatal(w.Code, w.Body, line)
	}
}
