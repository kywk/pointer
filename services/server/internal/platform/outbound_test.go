package platform

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOutboundReachesOnlyApprovedAddresses(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "site") }))
	defer site.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "proxy "+r.URL.Host) }))
	defer proxy.Close()
	port := site.URL[strings.LastIndex(site.URL, ":"):]
	get := func(internal, through, address string) (string, error) {
		t.Setenv("SOURCE_INTERNAL_HOSTS", internal)
		t.Setenv("SOURCE_PROXY", through)
		out, err := NewOutbound()
		if err != nil {
			t.Fatal(err)
		}
		res, err := (&http.Client{Transport: out.Transport(time.Second)}).Get(address)
		if err != nil {
			return "", err
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		return string(body), err
	}
	if _, err := get("", "", "http://localhost"+port); !errors.Is(err, ErrDestination) {
		t.Errorf("a private address was reached: %v", err)
	}
	for _, test := range []struct{ internal, through, address, want string }{
		{"LOCALHOST", "", "http://localhost" + port, "site"},
		// The proxy decides about everything outside, and nothing inside.
		{"", proxy.URL, "http://localhost" + port, "proxy localhost" + port},
		{"localhost", proxy.URL, "http://localhost" + port, "site"},
		{"localhost", proxy.URL, "http://public.example/x", "proxy public.example"},
	} {
		if got, err := get(test.internal, test.through, test.address); err != nil || got != test.want {
			t.Errorf("%+v: got %q %v", test, got, err)
		}
	}
	for _, wrong := range []string{"ftp://proxy", "http://", "%"} {
		t.Setenv("SOURCE_PROXY", wrong)
		if _, err := NewOutbound(); err == nil {
			t.Errorf("%s was accepted as a proxy", wrong)
		}
	}
}
