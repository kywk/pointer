# CI/CD & Controlled Analysis Agent Integration Guide

**English** | [繁體中文](ci-cd-and-agent-integration.md)

This guide covers Pointer v2's three external integration surfaces: CI/CD SBOM push (Husky Plugin / CI pipelines), CD deployment snapshot reporting, and the Controlled Analysis Agent for Stage-2 code-usage analysis plus VEX export. Exact schemas are defined in [contracts/openapi.yaml](../../contracts/openapi.yaml).

---

## 1. CI/CD SBOM Push (Service-Scoped Ingest Tokens)

1. Open **Software Assets → Service Detail → CI/CD Ingest Tokens** (requires service management permission).
2. Create a token with a name and optional expiration (1–3650 days). The plaintext secret is shown **once**; store it in your CI secret manager.
3. Tokens are strictly scoped to one `service_id` (`sbom:ingest`), support instant rotation and revocation, and are fully audited.

### Push CycloneDX 1.6 / 1.7 SBOM with Source Coordinates

```bash
curl --fail-with-body -X POST "$POINTER_URL/api/v1/services/$SERVICE_ID/sboms/ingest" \
  -H "Authorization: Bearer $POINTER_INGEST_TOKEN" \
  -F "buildId=pay-1.5.0" \
  -F "version=1.5.0" \
  -F "imageDigest=sha256:<64-char-hex>" \
  -F "repoUrl=https://git.internal.example/payments/pay-api" \
  -F "commitSha=<40-or-64-char-hex>" \
  -F "branch=main" \
  -F "sourceProvider=gitlab" \
  -F "ingestSource=husky" \
  -F "file=@bom.cdx.json;type=application/json"
```

- Allowed `sourceProvider` values: `github`, `gitlab`, `gitea`, `bitbucket`, `azure_devops`, `other`.
- Supplying `repoUrl` and `commitSha` enables automatic Stage-2 code-usage analysis whenever a production build hits a High/Critical vulnerability.

---

## 2. CD Deployment Events & Complete Snapshots

1. A System Admin creates a `CD` credential under **Administration → Credentials** (≥ 32 chars, no whitespace), bound to a specific service and environment (`Authorization: Bearer <id>.<secret>`).
2. Send deployment events during rollout and a `complete: true` snapshot after rollout finishes (only a complete snapshot proves prior vulnerable builds have exited production):

```bash
curl --fail-with-body -X POST "$POINTER_URL/api/v1/services/$SERVICE_ID/deployments/snapshots" \
  -H "Authorization: Bearer $POINTER_CD_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "snapshotId": "rollout-20261229-01",
    "environment": "production",
    "observedAt": "2026-12-29T01:00:00Z",
    "complete": true,
    "members": [{"buildId": "pay-1.5.0", "imageDigest": "sha256:<64-char-hex>", "count": 10}]
  }'
```

---

## 3. Controlled Analysis Agent (`/code-analysis`, System Admin Only)

1. **Internal allowlist**: Add internal agent hostnames to `SOURCE_INTERNAL_HOSTS` (HTTPS only).
2. **Separate credentials**: Create two `AGENT` credentials under **Administration → Credentials** (≥ 32 chars, no whitespace):
   - Dispatch credential (`credentialId`): used by Pointer when dispatching jobs.
   - Callback credential (`callbackCredentialId`): used by the agent when posting results.
3. **Configure `/code-analysis`**: Select `off` (default), `webhook`, or `corgi`, set endpoint/project/agent, attach both credentials, and set timeout (`30`–`7200` seconds).
4. **Callback & state machine**: Jobs transition `queued → dispatched → running → succeeded | failed | timed_out | cancelled`. Agents post structured verdicts (`used`, `possibly_used`, `not_used`, `undetermined`) and single evidence chains (`dependencyPath → callSites`) to `POST /api/v1/internal/analysis-jobs/{id}/result`.
   - Agent failures or missing coordinates always yield `undetermined` (never `not_affected`).
   - AI `not_used` verdicts require explicit human confirmation (`exclude` or `downgrade`).

---

## 4. VEX Export (OpenVEX & CycloneDX VEX)

Available on the **Service Detail** and **Alert Detail** pages or via API:
- `GET /api/v1/services/{id}/vex?format=openvex` (optional `&buildId=<id>`)
- `GET /api/v1/services/{id}/vex?format=cyclonedx`

Only Stage-1 `not_affected` or human-confirmed Stage-2 `not_used` + `exclude` (with complete reviewer, timestamp, and rationale) emit `not_affected`; all other confirmed hits remain `affected` / `exploitable`.
