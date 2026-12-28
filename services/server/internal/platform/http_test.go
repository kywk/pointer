package platform

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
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

func TestObserveGzipCompressesJSONAndSkipsPDF(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /json", func(w http.ResponseWriter, r *http.Request) {
		JSON(w, 200, map[string]string{"hello": "world"})
	})
	mux.HandleFunc("GET /pdf", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pdf")
		w.WriteHeader(200)
		w.Write([]byte("%PDF-1.4"))
	})

	req := httptest.NewRequest("GET", "/json", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	Observe(mux).ServeHTTP(rec, req)
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip Content-Encoding, got %q", rec.Header().Get("Content-Encoding"))
	}
	gr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gr.Close()
	body, err := io.ReadAll(gr)
	if err != nil || !strings.Contains(string(body), `"hello":"world"`) {
		t.Fatalf("unexpected decoded JSON body: %q err=%v", body, err)
	}

	pdfReq := httptest.NewRequest("GET", "/pdf", nil)
	pdfReq.Header.Set("Accept-Encoding", "gzip")
	pdfRec := httptest.NewRecorder()
	Observe(mux).ServeHTTP(pdfRec, pdfReq)
	if pdfRec.Header().Get("Content-Encoding") != "" {
		t.Fatalf("expected no compression for PDF, got %q", pdfRec.Header().Get("Content-Encoding"))
	}
	if pdfRec.Body.String() != "%PDF-1.4" {
		t.Fatalf("unexpected PDF body: %q", pdfRec.Body.String())
	}
}
