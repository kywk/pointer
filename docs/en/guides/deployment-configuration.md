# Pointer Deployment Configuration Guide

English | [繁體中文](../../guides/deployment-configuration.md)

This guide covers Pointer's deployment topologies, complete environment variable reference, TLS and database least-privilege configuration, OIDC/MFA, proxy/air-gapped networking, and capacity sizing. For first-login bootstrap and break-glass account rescue commands, see [deploy/README.md](../../../deploy/README.md).

> **Pre-Release Gate**: Before production rollout, collect live R01–R11 evidence and approval for the exact release candidate per the [Release Checklist](../../requirements/release.md).

---

## 1. Supported Deployment Topologies

Use the [managed entry](../../../deploy/trust/README.md) for production and rollback. Manual commands below are limited to isolated diagnostics.

All four topologies share [deploy/compose.yaml](../../../deploy/compose.yaml) with optional overlay files:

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

Inject variables from a managed secret store; never commit live `.env` files. Template: [deploy/.env.example](../../../deploy/.env.example).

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
| `PGHOST` | Yes | `db` | Database DNS hostname (`db` is reserved for bundled PostgreSQL) |
| `PGPORT` | Yes | `5432` | PostgreSQL port |
| `PGDATABASE` | Yes | `pointer` | Dedicated database name (empty DB on initial install) |
| `PGSSLMODE` | Yes | `disable` | Use `verify-full` for external PostgreSQL and trust the CA in Go/Flyway/backup containers |
| `PGUSER` / `PGPASSWORD` | Yes | `pointer` / — | Database owner for migrations and restore |
| `APP_PGUSER` / `APP_PGPASSWORD` | Yes | `pointer_app` / — | Runtime account for `api` & `worker` (read/write app data; append-only + result update on `audit`) |
| `BACKUP_PGUSER` / `BACKUP_PGPASSWORD` | Yes | `pointer_backup` / — | Backup account (read-only + backup run log writes) |
| `PG_SHARED_BUFFERS` | No | `1GB` | Bundled PostgreSQL `shared_buffers` (`8GB` on 32 GiB host) |
| `PG_CACHE_SIZE` | No | `3GB` | Bundled PostgreSQL `effective_cache_size` (`20GB` on 32 GiB host) |

Use three distinct login names and three independent passwords. Names must match `[a-z_][a-z0-9_-]{0,62}`. The bundled database reserves `postgres` and `pg_*`.

- **Empty bundled data directory**. During first initialization, `postgres-bootstrap.sh` creates three non-superuser logins, transfers database ownership to `PGUSER` and clears the bootstrap `postgres` password before TCP opens.
- **Existing bundled database**. In-place upgrades skip initialization. Have the DBA verify all three logins and their privileges. An existing superuser retains its privileges. To switch to a restricted owner, [restore a logical backup into a fresh bundled database](../../../deploy/postgres-bootstrap.md).
- **External databases and password rotation**. Have the DBA provision all three external logins. For either topology, coordinate password rotation with the DBA and update managed credentials.
- **Before Flyway**, the bundled `roles.sh` only checks credentials, logins and permissions. The owner needs CREATE on `public`. App and backup logins must have no owner membership and none of `SUPERUSER`, `CREATEDB`, `CREATEROLE`, `REPLICATION` or `BYPASSRLS`. Flyway reapplies grants through `afterMigrate.sql` on every run.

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
| `AUTO_REMEDIATION` | No | `false` | Keep disabled until V32 evidence checks and rollback rehearsal pass |
| `SBOM_MAX_BYTES` | No | `20971520` (20 MiB) | Max SBOM upload size (up to ~64 MiB; sync [apps/web/nginx.conf](../../../apps/web/nginx.conf) if raising past 64 MiB) |
| `BUNDLE_MAX_BYTES` | No | `2147483648` (2 GiB) | Max offline intel bundle size (up to 4 GiB; ensure equal `/tmp` headroom on API and Worker) |
| `BACKUP_AT` | No | `02:30,14:30` | Daily scheduled backup times (in system notification timezone) |
| `BACKUP_KEEP_DAYS` | No | `30` | Backup retention in days |

---

## 3. Approved rollout

Use Python 3.11+, Bash and a local Docker context. Start with a clean shell and exported variables. The table lists Compose defaults. The release script requires explicit database settings and three distinct accounts and passwords. For bundled PostgreSQL use `db`, `5432`, `disable`. Use regular TLS files, a private key with mode 600 or 400 and a valid certificate with a SAN matching the origin. Static checks cover these settings, the backup schedule and Compose syntax. Test actual mount access and CA trust separately.

Build once per platform following the [runbook](../../../deploy/README.md). On the build host, export VERSION and run `python3 -B deploy/release.py manifest`. Retain the JSON with the scan, acceptance results and approval. Transfer the exact images and checkout. Obtain both approved values independently from the protected record. The digest covers image IDs, deployment files and migrations. Verify host, topology and configuration separately. Prevent concurrent changes. For upgrades stop traffic and writers, back up and verify recovery before apply.

```bash
options=(--project pointer --database external --split)
python3 -B deploy/release.py check "${options[@]}" &&
  python3 -B deploy/release.py apply "${options[@]}" \
    --approved-version "${APPROVED_VERSION:?}" --approved-sha256 "${APPROVED_SHA256:?}" &&
  python3 -B deploy/verify.py --origin "${PUBLIC_ORIGIN:?}" --approved-version "$APPROVED_VERSION"
```

On failure, keep traffic closed and follow [recovery](backup-and-recovery.md). Use `--ca-file` for a private CA. Before opening traffic confirm migration V32, UI version, first admin login, Worker activity, feed freshness, backups and notification delivery.

---

## 4. Capacity Sizing Reference

- **Reference host**: 8 vCPU, 32 GiB RAM, SSD (co-located app + PostgreSQL for ~1,000 services / 5M components / 500K vulnerabilities).
- **External PostgreSQL tuning**: `shared_buffers=8GB`, `effective_cache_size=20GB`, `work_mem=16MB`, `random_page_cost=1.1` (Pointer disables JIT per connection and sets `pgxpool` `MaxConns >= 32`).
- **Disk headroom**: ~6 GB base DB; budget additional space for WAL, 30-day backups, index builds during the `V15`–`V32` upgrade, and ≥ 5 GB `/tmp` for OSV / offline bundles.

Before upgrading a single-account installation, stop writes and back up with the old configuration. Have the DBA verify the owner and provision the two restricted accounts and rerun migrate. Compose now requires both credential pairs. For an external database with a private CA, export PG_CA_FILE as the absolute path to a readable PEM certificate without a key. release.py adds private-ca.yaml automatically. Add -f deploy/private-ca.yaml to manual Compose calls. Test verify-full with valid and invalid trust and DNS names.
