package identity

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

func testServer(t *testing.T) *Server {
	t.Helper()
	t.Setenv("PUBLIC_ORIGIN", "https://site.invalid")
	t.Setenv("MASTER_KEY", base64.StdEncoding.EncodeToString([]byte(rand.Text() + rand.Text())[:32]))
	for _, name := range []string{"OIDC_ISSUER", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "REQUIRE_MFA", "LOGIN_LIMIT", "SESSION_TTL"} {
		t.Setenv(name, "")
	}
	s, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSecretStorage(t *testing.T) {
	s := testServer(t)
	value := rand.Text()
	purpose := label(11, 2)
	stored := s.seal(value, purpose)
	if bytes.Contains(stored, []byte(value)) || bytes.Equal(stored, s.seal(value, purpose)) {
		t.Fatal("expected independently encrypted values")
	}
	if got, err := s.open(stored, purpose); err != nil || got != value {
		t.Fatal("round trip failed")
	}
	for _, other := range []string{label(12, 2), label(11, 3), "totp:account"} {
		if _, err := s.open(stored, other); err == nil {
			t.Fatal("unexpected credential context")
		}
	}
	if _, err := testServer(t).open(stored, purpose); err == nil {
		t.Fatal("unexpected master key")
	}
}

func TestInvalidConfiguration(t *testing.T) {
	testServer(t)
	for _, pair := range [][2]string{
		{"PUBLIC_ORIGIN", "http://site.invalid"}, {"PUBLIC_ORIGIN", "https://site.invalid/path"},
		{"SESSION_TTL", "0s"}, {"LOGIN_LIMIT", "0"}, {"REQUIRE_MFA", "invalid"}, {"MASTER_KEY", ""},
		{"OIDC_ISSUER", "https://issuer.invalid"},
	} {
		t.Run(pair[0], func(t *testing.T) {
			t.Setenv(pair[0], pair[1])
			if _, err := New(nil); err == nil {
				t.Fatal("accepted invalid setting")
			}
		})
	}
}
