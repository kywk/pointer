package identity

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"pointer/server/internal/testdb"
)

func TestPoolTimingIsOptIn(t *testing.T) {
	db := testdb.New(t)
	for _, mode := range []string{"", "1"} {
		t.Setenv("POINTER_LOAD_TIMING", mode)
		s := testServer(t)
		s.db = db
		mux := http.NewServeMux()
		s.Route(mux, "GET", "probe", "public", 0, func(*Call) (any, error) { return true, nil })
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/probe", nil))
		if w.Code != http.StatusOK {
			t.Fatal(w.Code)
		}
		header := w.Header().Get("Server-Timing")
		if mode == "" {
			if header != "" {
				t.Fatal("timing exposed by default")
			}
			continue
		}
		value, ok := strings.CutPrefix(header, "pool;dur=")
		if ms, err := strconv.ParseFloat(value, 64); !ok || err != nil || ms < 0 {
			t.Fatalf("invalid timing %q", header)
		}
	}
}
