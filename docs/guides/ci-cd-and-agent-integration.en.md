# CI/CD & Controlled Analysis Agent Integration Guide

**English** | [繁體中文](ci-cd-and-agent-integration.md)

Start with the [CLI and examples](../../integrations/husky/README.md). Run commands in an isolated copy of `integrations/husky/` with Python 3.11 or later. Replace sample URLs, IDs, timestamps and digests with actual job evidence. See [OpenAPI](../../contracts/openapi.yaml) and the [HP01–12 replay index](husky-acceptance.md).

## 1. Submit an SBOM after a successful build

### Service and Husky setup

1. Create the service in Software Assets. As service manager, copy the API URL, service ID and examples from service details. Create a CI/CD ingest token (`sbom:ingest`) and save the one-time value in a secret manager. Rotation or revocation invalidates the old value. Check the audit log and update the alias.
2. Map each source directory in a monorepo to its own configuration, service ID and token alias. Use a fresh output directory per build. Trusted CI controls the destination and alias. Mount the matching source and artifacts read-only. Keep secrets out of arguments, configuration, logs and attachments. Keep company data away from public AI and scanning services.
3. Follow [H1–H7](../requirements/husky-plugin-contract.md) to trigger separate steps after CI and CD success. Report plugin errors independently and preserve pipeline outcomes. Use `pipeline.succeeded`, `deployment.succeeded` and `onError=continue`. The Husky revision reviewed in the README blocks container egress, forwards only identifiers and lacks CLI secret injection. Have a separate authorized uploader recheck restricted artifacts against trusted configuration. Verify file transfer, alias injection and response handling before enabling delivery. Rerun the plugin without redeploying.

The sample `plugin.yaml` runs prepare. Supply trusted `config.json` and the matching source subdirectory under `/husky/artifacts/`. Collect three files from `/husky/output/ci/`. Check the approved image and mounts against the README. Use JSON syntax for `config.example.yaml` (Spring) and `config.{vue,node,go}.json`. Spring generation also needs the `jar` path from this build.

### Prepare and upload

Try the bundled Spring Boot fixture first. For real builds edit the [configuration template](../../integrations/husky/config.example.json) after copying and before running the CLI.

```sh
cp config.example.json config.json
python3 -I -B pointer.py validate config.json check-42
python3 -I -B pointer.py prepare config.json orders-42
```

- Set `api` to an HTTPS URL ending in `/api/v1`. Resolve `source` relative to the config and `sbom` relative to the source. List known versioned PURLs in `expected` and supply `sbomSha256` for an existing SBOM.
- In `build`, set the external string `buildId`, `version`, HTTPS `repoUrl`, `branch`, lowercase 40- or 64-digit hexadecimal `commitSha` and `sourceProvider` (`github/gitlab/gitea/bitbucket/azure_devops/other`). Give different artifacts rebuilt from one commit distinct build names. Use legacy `imageDigest` for images or pair `artifactType` (`image/jar/war/archive/package/binary`) with `artifactDigest` (`sha256:` plus 64 lowercase hex digits for the delivered artifact). Only images may carry both forms and the digests must agree.
- Optional `validate` checks an existing SBOM. `prepare` reuses CycloneDX JSON 1.6 or 1.7 and invokes pinned cdxgen for 1.6 only when absent. Prepare offline dependencies without credentials. Stop on invalid versions, source conflicts or missing dependencies. Correct the inputs and use a fresh directory. For generated files pass stdout’s `sbomSha256` via trusted CI output to the uploader’s `POINTER_GENERATED_SHA256`.

Inject the token named by `tokenEnv` only for authorized upload and polling. Use `SSL_CERT_FILE` for an internal CA. The uploader rechecks `bom.cdx.json` and `build.json` before sending multipart to `POST /api/v1/services/{id}/sboms/ingest`. Direct clients send the ingest bearer token, a stable `Idempotency-Key`, individual build fields, `ingestSource=husky` and `file`. A JSON envelope is also supported.

```sh
python3 -I -B pointer.py upload config.json orders-42 --timeout 60
```

### Track and retry

See the [Plugin API table](../../integrations/husky/README.md#api-與重送) for payload limits and replay identifiers. The manifest allows 300 seconds for preparation. The separate uploader defaults to 60 seconds across POST and polling, with up to three additional retries shared across the command. It polls immediately, then waits one second between pending responses. Archive each result before resuming.

Archive `result.json` at each step before the next command updates it. Record stage, status, retries, reason and IDs.

| Observation | Action |
|---|---|
| No 202 | Connection errors, 408, 429 and 5xx allow up to three retries within the deadline, honoring Retry-After. Refresh credentials and rerun upload with the same config, directory, bytes and `Idempotency-Key`. Check access for 401/403 and conflicting builds or IDs for 409. Never force an overwrite. |
| 202, `accepted` or `processing` | Upload polls `GET /api/v1/services/{id}/sboms/ingest/jobs/{jobId}`. After timeout resume with the same service, original active token and actual job ID, e.g. `python3 -I -B pointer.py poll config.json orders-42 8 --timeout 60`. |
| `poll_unavailable` | The server may be older or the job invisible. Retain acceptance evidence and have an authorized user sign in. The general jobs route in Location requires a session. |
| `failed` or `completed` | Investigate job errors. Prepare again for a new key if corrected SBOM bytes change. Completion covers import only. Check matching progress and gaps on the service page. |

## 2. Deployments, remediation and recovery

### Configure environments and report observed state

Service managers can review classification on the service page. Environments inherit `PRODUCTION_ENVIRONMENTS` until overridden. For session-based `GET/PUT /api/v1/services/{id}/environments`, send Origin, CSRF, `name`, `production` and `version` on PUT (0 for creation, current value for edits). Reload on 409. Review open cases after demotion. CD cannot change classification.

A system administrator creates a CD credential under integration credentials scoped to the service and environment (secret of at least 32 characters without whitespace). Inject `id.secret` into the variable named by `cdTokenEnv`. Save a separate `cd.json`.

```json
{
  "schemaVersion": 1,
  "api": "https://pointer.example.org/api/v1",
  "serviceId": 1,
  "environment": "production",
  "cdTokenEnv": "POINTER_ORDERS_PROD_CD"
}
```

Report actual deployments only after success. Pending approval or failure leaves the live state unchanged. Place upstream `deployment.json` in a dedicated directory per report. Use the external CI build name (`buildName` in the 202 response, never numeric `buildId`) and the same artifact digest.

- For an event, supply `eventId`, `environment`, `observedAt`, `action` (`deploy/rollback/remove`), `buildId` and artifact identity. Run `python3 -I -B pointer.py event cd.json rollout-42`. One event cannot establish that old instances exited.
- For counts by version, set `complete: true` only when all instances are covered. Supply actual completion time `deployedAt` on the event or each member, no later than `observedAt`. Omit it if unknown. Example for `observation-43/deployment.json` follows.

```json
{
  "snapshotId": "orders-prod-43",
  "environment": "production",
  "observedAt": "2026-12-29T01:00:00Z",
  "complete": true,
  "members": [{
    "buildId": "orders-42",
    "imageDigest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "deployedAt": "2026-12-29T00:58:00Z",
    "count": 10
  }]
}
```

```sh
python3 -I -B pointer.py snapshot cd.json observation-43
```

The commands use the CD bearer credential and POST to the service’s `deployments/events` and `deployments/snapshots` respectively. Replay the original file and ID. Track `reported` by `reportId` and investigate `partial` or `unconfirmed`. If CD arrived first, supply the SBOM and compare the latest build with live versions, counts, SHAs, digests and times per environment on the service page.

### Track production alerts

Open alert details or page through `GET /api/v1/alerts/{id}/remediations` with an authorized session. Compare builds, commit SHAs, SBOM revisions, component PURLs and versions, deployment evidence, effective and recorded times. Check original notifications and subsequent invalidations. Track current exposure (`standing=cleared`) separately from workflow status (`state=fixed`, awaiting verification).

With automatic remediation enabled, two vulnerable and eight updated instances still count as affected. A complete snapshot showing only ten updated instances can support a remediation record once all artifacts match their SBOMs, the last vulnerable exit time is known and completed matching explicitly excludes every replacement version of each affected component. Ordinary open cases await verification. Preserve manual decisions and reviews. Resolve missing data, absent packages, unlisted versions, unknown times or conflicting evidence before reassessment. AI findings or UAT changes alone cannot close a case.

Recheck current evidence and resolve blockers during manual verification. Report an actual rollback with a newer observation. If exposure returns, check for resumed handling or a linked case after closure. Retain prior history and notifications.

### HP12 upgrade from V28 and recovery

1. Follow the [deployment runbook](../../deploy/README.md). Block traffic and writes, stop web, API and separate workers. Retain old images, settings and migrations. Secure the master key separately. Run `pointer_compose exec -T backup /bin/sh /backup.sh now`, verify the checksum and off-host copy and test restoration into an empty database before upgrading.
2. Keep `AUTO_REMEDIATION=false` (default off) on API and workers. Run candidate migrations through V32, check readiness and heartbeat, then [replay HP12](husky-acceptance.md#hp12), compare old cases and audits and exercise manual handling. Pilot one test service and compare manual findings before setting the flag to `true` and recreating the affected processes. The setting applies to the process and can affect other services.
3. On anomalies, disable automatic remediation and apply the change first. Existing records still need invalidation and rollback checks. Then suspend plugin dispatch. Retain replay evidence and manual handling. To revert binaries, stop writes, confirm migrations have stopped and preserve the database. Follow [backup and recovery](backup-and-recovery.en.md) to restore a compatible backup into a new empty database with old release files and the original master key. Run migrate and recover, reconcile notifications and changes since backup before switching traffic. Never delete migrations to downgrade.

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
