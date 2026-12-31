# Backup, Schema Upgrade & Disaster Recovery Guide

**English** | [繁體中文](backup-and-recovery.md)

## 1. Automated & On-Demand Backups

- **Schedule**: The `backup` container runs at `BACKUP_AT` (default `02:30,14:30` in notification timezone), writing `.dump` + SHA-256 checksum files to `BACKUP_DIR` with a separately administered retention policy matching `BACKUP_KEEP_DAYS` (default `30`). The writer no longer expires files. Missing a backup for > 26 hours triggers a system alert.
- **Pre-upgrade manual backup**:
  ```bash
  pointer_compose exec -T backup /bin/sh /backup.sh now
  ```
- **Key custody separation**: `MASTER_KEY` is **never** included in database backups. Store it in an independent secret manager. Losing `MASTER_KEY` invalidates stored integration credentials and local TOTP secrets (requiring re-enrollment and `reset-account` rescue).

---

## 2. Schema Upgrade Runbook (`V14 → V31`)

Flyway migrations live in [db/migrations/](../../db/migrations/) (**preserving skipped `V19`**) and match `schema` in `services/server/internal/platform/http.go`. Always block external writes, stop `web`/`api`/`worker`, take a verified manual backup, and then run migrations.

| Range | Key Changes & Operational Notes |
| --- | --- |
| **V14 → V15** | Locks `assessment` to backfill component search keys and build risk indexes (~10s for 510k rows, ~2× temporary space); size maintenance window & WAL on a replica first |
| **V15 → V22** | Introduces 3-account split (`APP_PGUSER` / `BACKUP_PGUSER`); triggers background advisory re-parse and matching; **re-import existing SBOMs** so OS source-package & epoch metadata are populated; `V22` briefly blocks CD deployment writes |
| **V22 → V28** | Adds v2 tables and matching performance indexes: `V23` (CI ingest tokens & source coordinates), `V24` (vulnerable surfaces & `ai.surface`), `V25` (`reachability_setting`, `agent` credentials, code-usage assessments & analysis jobs), `V26` (3-layer overview indexes), `V27` (vulnerability merge, SBOM job & revision matching indexes), `V28` (index for team component lists; blocks SBOM imports while it builds). Controlled analysis agent defaults to `off` |
| **V28 → V31** | V29 backfills image identities, V30 adds per-service environment overrides and V31 records remediation history. Leave automatic writes off while checking replay, manual verification and [rollback](ci-cd-and-agent-integration.en.md). |

**Rollback policy**: Never downgrade schema in place or delete the original data directory. Keep the original DB for inspection and restore the pre-upgrade dump into a fresh empty database.

---

## 3. Restore from Backup & Notification Reconciliation

```bash
# 1. Stop services, record outage timestamp, create clean PGDATA_DIR
pointer_compose down
export PGDATA_DIR=/srv/pointer/db-restored
mkdir -m 700 "$PGDATA_DIR"

# 2. Start empty DB and restore (verifies SHA-256; refuses non-empty DB)
pointer_compose up -d --wait db
pointer_compose run --rm --no-deps restore pointer-YYYYMMDDTHHMMSSZ.dump

# 3. Run migrations & role grants (add --no-deps for external PostgreSQL)
pointer_compose run --rm migrate

# 4. Inject original MASTER_KEY and reconcile held notifications
pointer_compose run --rm --no-deps api recover --stopped-at 2026-12-29T01:00:00+08:00

# 5. Start services
pointer_compose up -d
```

### Post-Restore Checklist
1. **Re-authenticate**: All prior sessions are invalidated on restore.
2. **Reconcile held deliveries**: Open **Administration → Backup & Recovery (`/recovery`)** to approve resend or skip for deliveries whose pre-outage status is unknown (post-outage deliveries auto-resume; closed alerts auto-skip).
3. **Verify & replay**: Send a test email/Slack notification, confirm intel feeds resume, and replay post-backup SBOMs and deployment snapshots.
4. **Never copy PGDATA snapshots directly**: Disk-level copies bypass restore detection and risk duplicate outbound notifications.

On the independent storage host use `python3 -B deploy/archive.py "$DUMP" "$VAULT" "$DIGEST"` with absolute paths and a trusted backup record digest. Enforce retention and deny replacement, deletion and retention changes at the storage layer. Test those permissions separately. Quarantine partial transfers. A different operator must test recovery, record UTC recovery points, downtime, WAL, locks and peak storage, then reconcile notifications and revoked sessions. Use separate rollback approval only for proven compatibility without schema changes.
