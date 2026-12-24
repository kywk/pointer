package platform

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestFailuresAreTraceable(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /items/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") == "0" {
			panic("private-value")
		}
		Fault(w, fmt.Errorf("private-value: %w", &pgconn.PgError{Code: "57014", Message: "private-value"}))
		Error(w, 503, "unavailable", "")
	})
	for _, c := range []struct {
		path, sent, want string
		status           int
	}{
		{"/items/7781?q=private-value", "0123456789abcdef0123456789abcdef", "class=*pgconn.PgError sqlstate=57014", 503},
		{"/items/0?q=private-value", "forged id=1", "class=panic:string", 500},
	} {
		logged.Reset()
		r := httptest.NewRequest("GET", c.path, nil)
		r.Header.Set("X-Request-Id", c.sent)
		r.Header.Set("Cookie", "session=private-value")
		w := httptest.NewRecorder()
		Observe(mux).ServeHTTP(w, r)
		var body struct{ RequestID string }
		json.Unmarshal(w.Body.Bytes(), &body)
		id := w.Header().Get("X-Request-Id")
		if w.Code != c.status || id == "" || body.RequestID != id || plainID.MatchString(c.sent) != (id == c.sent) {
			t.Fatal(w.Code, id, w.Body)
		}
		line := logged.String()
		for _, want := range []string{"id=" + id + " method=GET route=\"/items/{id}\"", c.want} {
			if !strings.Contains(line, want) {
				t.Fatal("missing", want, "in", line)
			}
		}
		for _, secret := range []string{"private-value", "7781", "forged"} {
			if strings.Contains(line, secret) {
				t.Fatal("logged", secret, line)
			}
		}
	}
}
