# Pointer Deployment Configuration Guide

**English** | [繁體中文](deployment-configuration.md)

This guide covers Pointer's deployment topologies, complete environment variable reference, TLS and database least-privilege configuration, OIDC/MFA, proxy/air-gapped networking, and capacity sizing. For first-login bootstrap and break-glass account rescue commands, see [deploy/README.md](../../deploy/README.md).

> **Pre-Release Gate**: Before production rollout, collect live R01–R11 evidence and approval for the exact release candidate per the [Release Checklist](../requirements/release.md).

---

## 1. Supported Deployment Topologies

All four topologies share [deploy/compose.yaml](../../deploy/compose.yaml) with optional overlay files:

| Topology | Database | Worker | Compose Overlays | `deploy/release.py` Flags |
| --- | --- | --- | --- | --- |
| Single-node (trial / small) | Bundled PostgreSQL | Merged with API (`all`) | `-f deploy/compose.yaml -f deploy/postgres.yaml` | `--database bundled` |
| Bundled DB + split worker | Bundled PostgreSQL | Dedicated `worker` | `-f deploy/compose.yaml -f deploy/postgres.yaml -f deploy/split.yaml` | `--database bundled --split` |
| External DB + merged worker | External PostgreSQL | Merged with API (`all`) | `-f deploy/compose.yaml` | `--database external` |
| External DB + split worker (recommended) | External PostgreSQL | Dedicated `worker` | `-f deploy/compose.yaml -f deploy/split.yaml` | `--database external --split` |

- **Network exposure**: Only `web` (Nginx) publishes HTTPS (`${BIND_ADDRESS}:${HTTPS_PORT} -> 443`). `api`, `worker`, and `db` expose no host ports.
- **Pinned digests**: Base images (PostgreSQL 17.12, Flyway 13.15.0) are pinned by SHA-256 digest in Dockerfiles and Compose.

---

## 2. Environment Variable Reference

Inject variables from a managed secret store; never commit live `.env` files. Template: [deploy/.env.example](../../deploy/.env.example).

### 2.1 Images, Networking & Mounts

| Variable | Required | Default | Notes |
| --- | --- | --- | --- |
| `VERSION` | Yes | — | Unique, non-reusable image tag shared by `api` and `web` |
| `PUBLIC_ORIGIN` | Yes | — | Exact HTTPS origin opened by users (with non-default port, **no trailing slash**); used for `Origin` checks and OIDC callback |
| `BIND_ADDRESS` | No | `127.0.0.1` | Host bind IP for HTTPS |
| `HTTPS_PORT` | No | `8443` | Host HTTPS port |
| `TLS_DIR` | Yes | — | Absolute host path mounted to `/tls:ro` containing `site.crt` and unencrypted `site.key` (owner-read only) |
| `PGDATA_DIR` | Bundled DB | — | Absolute host path for bundled PostgreSQL data (no symlinks, disjoint from other mounts) |
| `BACKUP_DIR` | Yes | — | Absolute host path for backups (mount off-host storage in production) |

### 2.2 Database & 3-Account Least Privilege

| Variable | Required | Default | Notes |
| --- | --- | --- | --- |
| `PGHOST` | External DB | `db` | Database DNS hostname (`db` is reserved for bundled PostgreSQL) |
| `PGPORT` | No | `5432` | PostgreSQL port |
| `PGDATABASE` | No | `pointer` | Dedicated database name (empty DB on initial install) |
| `PGSSLMODE` | External: `verify-full` | `disable` | Use `verify-full` for external PostgreSQL and trust the CA in Go/Flyway/backup containers |
| `PGUSER` / `PGPASSWORD` | Yes | `pointer` / — | Database owner; used **only** by `migrate` and `restore` |
| `APP_PGUSER` / `APP_PGPASSWORD` | Recommended | `pointer_app` / — | Runtime account for `api` & `worker` (read/write app data; append-only + result update on `audit`) |
| `BACKUP_PGUSER` / `BACKUP_PGPASSWORD` | Recommended | `pointer_backup` / — | Backup account (read-only + backup run log writes) |
| `PG_SHARED_BUFFERS` | No | `1GB` | Bundled PostgreSQL `shared_buffers` (`8GB` on 32 GiB host) |
| `PG_CACHE_SIZE` | No | `3GB` | Bundled PostgreSQL `effective_cache_size` (`20GB` on 32 GiB host) |

> Use distinct passwords for all three accounts. For external PostgreSQL, pre-create `APP_PGUSER` and `BACKUP_PGUSER` as non-superuser, non-owner roles; Flyway `afterMigrate.sql` re-applies grants after every migration.

### 2.3 Security, Sessions & OIDC

| Variable | Required | Default | Notes |
| --- | --- | --- | --- |
| `MASTER_KEY` | Yes | — | 32 random bytes encoded as standard Base64 (`openssl rand -base64 32`) for AES-256-GCM encryption of TOTP secrets and integration credentials; **store separately from DB backups** |
| `SESSION_TTL` | No | `8h` | Session cookie (`Secure; HttpOnly; SameSite=Lax`) lifetime |
| `LOGIN_LIMIT` | No | `5` | Failed local login threshold within 15 minutes before lockout |
| `REQUIRE_MFA` | No | `false` | Require MFA for all accounts (System & Security Admins always require MFA regardless) |
| `OIDC_ISSUER` / `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | If OIDC enabled | Empty | Set all three together or leave all empty; callback URL is `<PUBLIC_ORIGIN>/api/v1/oidc/callback` (Authorization Code + PKCE S256 + `openid`) |

### 2.4 Outbound Proxy, Limits, Production Environments & Backups

| Variable | Required | Default | Notes |
| --- | --- | --- | --- |
| `SOURCE_PROXY` | No | Empty | Enterprise HTTP(S) proxy shared by intel feeds, Slack, and public AI endpoints |
| `SOURCE_INTERNAL_HOSTS` | No | Empty | Comma-separated internal hostnames (mirrors, internal AI, controlled analysis agent) allowed to connect directly without proxy |
| `SLACK_API_URL` | No | `https://slack.com/api` | Override HTTPS URL when routing Slack through an internal gateway |
| `PRODUCTION_ENVIRONMENTS` | No | `production,prod` | Comma-separated production environment names (case-insensitive) governing production alerts and automatic Stage-2 code analysis |
| `SBOM_MAX_BYTES` | No | `20971520` (20 MiB) | Max SBOM upload size (up to ~64 MiB; sync [apps/web/nginx.conf](../../apps/web/nginx.conf) if raising past 64 MiB) |
| `BUNDLE_MAX_BYTES` | No | `2147483648` (2 GiB) | Max offline intel bundle size (up to 4 GiB; ensure equal `/tmp` headroom on API and Worker) |
| `BACKUP_AT` | No | `02:30,14:30` | Daily scheduled backup times (in system notification timezone) |
| `BACKUP_KEEP_DAYS` | No | `30` | Backup retention in days |

---

## 3. Preflight Check & Approved Apply

```bash
# 1. Static preflight (no containers started, no writes)
python3 -B deploy/release.py check --project pointer --database external --split

# 2. Apply approved release candidate
python3 -B deploy/release.py apply --project pointer --database external --split \
  --approved-version "${APPROVED_VERSION:?}"

# 3. Post-deploy health verification
curl -fsS "$PUBLIC_ORIGIN/health/ready"
curl -fsS "$PUBLIC_ORIGIN/api/v1/status"
```

---

## 4. Capacity Sizing Reference

- **Reference host**: 8 vCPU, 32 GiB RAM, SSD (co-located app + PostgreSQL for ~1,000 services / 5M components / 500K vulnerabilities).
- **External PostgreSQL tuning**: `shared_buffers=8GB`, `effective_cache_size=20GB`, `work_mem=16MB`, `random_page_cost=1.1` (Pointer disables JIT per connection and sets `pgxpool` `MaxConns >= 32`).
- **Disk headroom**: ~6 GB base DB; budget additional space for WAL, 30-day backups, `V15`–`V27` index builds, and ≥ 5 GB `/tmp` for OSV / offline bundles.
