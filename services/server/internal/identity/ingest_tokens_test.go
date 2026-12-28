package identity_test

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pointer/server/internal/identity"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

func TestIngestTokenLifecycleAndAuth(t *testing.T) {
	db := testdb.New(t)
	api := testapi.New(t, db, func(m *http.ServeMux, auth *identity.Server) {
		identity.RegisterOrganization(m, auth)
		auth.Route(m, "POST", "services/{id}/ingest-check", "ingest", 1024, func(c *identity.Call) (any, error) {
			scope := c.Req.URL.Query().Get("scope")
			if scope == "" {
				scope = "sbom:ingest"
			}
			id, denied, err := c.AuthorizeIngest(scope)
			if err != nil || denied != nil {
				return denied, err
			}
			return map[string]any{"tokenId": id}, nil
		})
	})

	pay := api.Root.Create("teams", object{"name": "付款組"})
	ship := api.Root.Create("teams", object{"name": "物流組"})
	owner := api.Member("owner", pay, "team_owner")
	dev := api.Member("dev", pay, "developer")
	viewer := api.Member("viewer", pay, "viewer")
	collab := api.Member("collab", ship, "team_owner")
	security := api.Account("security", object{"roles": []string{"security_admin"}})

	project := owner.Create("projects", object{"name": "商城", "teamId": pay})
	svc := owner.Create("services", object{"name": "付款", "projectId": project})
	otherSvc := collab.Create("services", object{"name": "物流", "projectId": collab.Create("projects", object{"name": "配送", "teamId": ship})})
	owner.Do("PUT", fmt.Sprintf("services/%d/grants", svc), object{"version": 1, "teamIds": []int64{ship}}, 200)

	base := fmt.Sprintf("services/%d/ingest-tokens", svc)

	// Only owning team_owner and security_admin (can_deploy) can manage tokens.
	for _, who := range []*testapi.Client{dev, viewer, collab} {
		who.Do("GET", base, nil, 403)
		who.Do("POST", base, object{"name": "ci"}, 403)
	}
	api.Root.Do("GET", base, nil, 404)
	api.Root.Do("POST", base, object{"name": "ci"}, 404)
	foreignOwner := api.Member("foreign", api.Root.Create("teams", object{"name": "稽核組"}), "team_owner")
	foreignOwner.Do("GET", base, nil, 404)
	foreignOwner.Do("POST", base, object{"name": "ci"}, 404)

	// Validation on create.
	owner.Do("POST", base, object{"name": " "}, 422)
	owner.Do("POST", base, object{"name": "bad", "scopes": []string{"admin"}}, 422)
	owner.Do("POST", base, object{"name": "expired", "expiresAt": time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)}, 422)

	// Create by team_owner; plaintext token shown once.
	created := owner.Do("POST", base, object{"name": "husky-ci"}, 200)
	tokenID := int64(created["id"].(float64))
	plaintext, _ := created["token"].(string)
	if !strings.HasPrefix(plaintext, fmt.Sprintf("%d.", tokenID)) {
		t.Fatalf("unexpected token format: %q", plaintext)
	}
	_, secret, _ := strings.Cut(plaintext, ".")
	if len(secret) != 43 {
		t.Fatalf("expected 43-char base64url secret, got %d", len(secret))
	}
	if prefix := testapi.Get(created, "tokenPrefix"); prefix != fmt.Sprintf("%d.%s", tokenID, secret[:6]) {
		t.Fatalf("unexpected prefix %q", prefix)
	}

	// Only SHA-256 secret_hash is stored in DB, never plaintext.
	storedHash := testapi.Value[[]byte](api, "SELECT secret_hash FROM ingest_token WHERE id=$1", tokenID)
	sum := sha256.Sum256([]byte(secret))
	if string(storedHash) != string(sum[:]) {
		t.Fatal("stored secret_hash is not sha256(secret)")
	}

	// Duplicate active name (case-insensitive) -> 409.
	owner.Do("POST", base, object{"name": "HUSKY-CI"}, 409)

	// security_admin can also create & list; list never exposes token or hash.
	secCreated := security.Do("POST", base, object{"name": "github-actions"}, 200)
	secTokenID := int64(secCreated["id"].(float64))
	secPlain := secCreated["token"].(string)
	list := owner.Do("GET", base, nil, 200)
	if got := testapi.Get(list, "total"); got != "2" {
		t.Fatalf("total=%s, want 2", got)
	}
	if got := testapi.Get(list, "items.0.token"); got != "<nil>" {
		t.Fatalf("list leaked plaintext token: %s", got)
	}

	// Permission checks on rotate and revoke.
	for _, who := range []*testapi.Client{dev, viewer, collab} {
		who.Do("POST", fmt.Sprintf("%s/%d/rotate", base, tokenID), object{"version": 1}, 403)
		who.Do("DELETE", fmt.Sprintf("%s/%d", base, tokenID), nil, 403)
	}
	owner.Do("POST", fmt.Sprintf("%s/0/rotate", base), object{"version": 1}, 404)
	owner.Do("POST", fmt.Sprintf("%s/abc/rotate", base), object{"version": 1}, 404)
	owner.Do("DELETE", fmt.Sprintf("%s/0", base), nil, 404)

	// Valid Bearer token authenticates and updates last_used_at.
	checkPath := fmt.Sprintf("services/%d/ingest-check", svc)
	api.Root.Do("POST", checkPath, nil, 200, "Authorization", "Bearer "+plaintext)
	if !testapi.Value[bool](api, "SELECT last_used_at IS NOT NULL FROM ingest_token WHERE id=$1", tokenID) {
		t.Fatal("last_used_at was not updated")
	}

	// Wrong scope -> 403 + sbom.ingest.access denial audit under ingest:<id>.
	api.Root.Do("POST", checkPath+"?scope=other:scope", nil, 403, "Authorization", "Bearer "+plaintext)
	// Cross-service -> 403 + sbom.ingest.access denial audit.
	api.Root.Do("POST", fmt.Sprintf("services/%d/ingest-check", otherSvc), nil, 403, "Authorization", "Bearer "+plaintext)
	if got := testapi.Value[string](api, "SELECT string_agg(result,' ' ORDER BY id) FROM audit_event WHERE action='sbom.ingest.access' AND actor=$1", fmt.Sprintf("ingest:%d", tokenID)); got != "denied denied×1" {
		t.Fatalf("unexpected token denial audit: %q", got)
	}

	// Anonymous denials for cd.access and sbom.ingest.access stay isolated.
	api.Root.Do("POST", checkPath, nil, 401)
	api.Root.Do("POST", checkPath, nil, 401, "Authorization", "Bearer bad")
	api.Root.Do("POST", checkPath, nil, 401, "Authorization", fmt.Sprintf("Bearer %d.wrongsecret", tokenID))
	api.Root.Do("POST", fmt.Sprintf("services/%d/deployment-access", svc), object{"environment": "production"}, 401)
	api.Root.Do("POST", fmt.Sprintf("services/%d/deployment-access", svc), object{"environment": "production"}, 401)
	if got := testapi.Value[string](api, "SELECT string_agg(result,' ' ORDER BY id) FROM audit_event WHERE action='sbom.ingest.access' AND actor='anonymous'"); got != "denied denied×2" {
		t.Fatalf("sbom.ingest.access anonymous audit: %q", got)
	}
	if got := testapi.Value[string](api, "SELECT string_agg(result,' ' ORDER BY id) FROM audit_event WHERE action='cd.access' AND actor='anonymous'"); got != "denied denied×1" {
		t.Fatalf("cd.access anonymous audit: %q", got)
	}

	// Rotation requires matching version, invalidates old secret immediately, shows new secret once.
	owner.Do("POST", fmt.Sprintf("%s/%d/rotate", base, tokenID), object{"version": 99}, 409)
	rotated := owner.Do("POST", fmt.Sprintf("%s/%d/rotate", base, tokenID), object{"version": 1}, 200)
	newPlain := rotated["token"].(string)
	if newPlain == plaintext {
		t.Fatal("rotated token matched old token")
	}
	api.Root.Do("POST", checkPath, nil, 401, "Authorization", "Bearer "+plaintext)
	api.Root.Do("POST", checkPath, nil, 200, "Authorization", "Bearer "+newPlain)

	// Expired token -> 401.
	testdb.Exec(t, db, "UPDATE ingest_token SET expires_at=now()-interval '1 second' WHERE id=$1", secTokenID)
	api.Root.Do("POST", checkPath, nil, 401, "Authorization", "Bearer "+secPlain)

	// Revoke with version mismatch -> 409; unknown field -> 422; valid version -> 200.
	owner.Do("DELETE", fmt.Sprintf("%s/%d", base, tokenID), object{"unknown": 1}, 422)
	owner.Do("DELETE", fmt.Sprintf("%s/%d", base, tokenID), object{"version": 1}, 409)
	owner.Do("DELETE", fmt.Sprintf("%s/%d", base, tokenID), object{"version": 2}, 200)
	api.Root.Do("POST", checkPath, nil, 401, "Authorization", "Bearer "+newPlain)

	// Rotating or revoking an already revoked token -> 409.
	owner.Do("POST", fmt.Sprintf("%s/%d/rotate", base, tokenID), object{"version": 3}, 409)
	owner.Do("DELETE", fmt.Sprintf("%s/%d", base, tokenID), nil, 409)

	// Empty body DELETE works without version constraint, and frees the token name for reuse.
	req := httptest.NewRequestWithContext(t.Context(), "DELETE", fmt.Sprintf("/api/v1/%s/%d", base, secTokenID), nil)
	_ = req // verified via owner.Do with nil body (marshals no body when data==nil)
	owner.Do("DELETE", fmt.Sprintf("%s/%d", base, secTokenID), nil, 200)
	reused := owner.Do("POST", base, object{"name": "husky-ci"}, 200)
	reusedPlain := reused["token"].(string)

	// Disabled service rejects token use with 409 disabled + audit event.
	owner.Do("PUT", fmt.Sprintf("services/%d/state", svc), object{"version": 2, "enabled": false}, 200)
	api.Root.Do("POST", checkPath, nil, 409, "Authorization", "Bearer "+reusedPlain)
	if got := testapi.Value[string](api, "SELECT result FROM audit_event WHERE action='sbom.ingest.access' AND actor=$1 ORDER BY id DESC LIMIT 1", fmt.Sprintf("ingest:%v", reused["id"])); got != "denied" {
		t.Fatalf("disabled service audit=%q, want denied", got)
	}
	// Disabled service also hides token management endpoints via visible_services -> 404.
	owner.Do("GET", base, nil, 404)
	owner.Do("POST", base, object{"name": "x"}, 404)
}
