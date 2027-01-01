# Backup, Schema Upgrade & Disaster Recovery Guide

English | [繁體中文](../../guides/backup-and-recovery.md)

## 1. Automated & On-Demand Backups

- The `backup` container runs at `BACKUP_AT` (default `02:30,14:30` in the notification time zone) and writes a `.dump` and SHA-256 checksum file to `BACKUP_DIR`. The independent vault administrator configures retention and expiry according to `BACKUP_KEEP_DAYS` (default `30`). Missing a backup for over 26 hours triggers a system alert.
- Before an upgrade or high-risk maintenance, wait for the scheduled writer to finish and run a manual backup.
  ```bash
  pointer_compose exec -T backup /bin/sh /backup.sh now
  ```
- Use a restricted off-host staging directory for `BACKUP_DIR`. It contains inventories, alerts, and encrypted credentials. All scheduled and manual writers for one database must share this directory on a filesystem that supports atomic directory creation and hard links. Each writer acquires `.backup.lock` and publishes the checksum before publishing the dump. If the lock is busy, wait for the active run. If an interruption leaves the lock behind, confirm the writer has exited and inspect `backup_run` and the files before an administrator handles the stale lock and incomplete copy.
- Assign separate custodians for `MASTER_KEY` in an independent secret manager. The database backup contains encrypted credential data. If the master key is lost, re-enroll integration credentials and use `reset-account` to recover local TOTP access.

### Off-host archiving

Keep `file`, `digest`, and the backup time from the successful `backup_run` in a protected independent record. On the separate archive host, run this command as the vault writer. Use absolute paths for `DUMP` and `VAULT`. Select the recorded dump and digest, and use a destination with retention enforced by storage.

```bash
python3 -B deploy/archive.py "$DUMP" "$VAULT" "$DIGEST"
```

The vault writer needs to create new objects and read them back. Storage must deny attempts to alter, replace, or delete existing objects or shorten their retention. The archiver claims the checksum name and then the dump name using exclusive creation. It writes the checksum after the stored dump reads back with the trusted digest. If the command fails or the checksum is empty, treat the pair as incomplete and have the vault administrator quarantine it. Retry in a new directory with the same retention policy and preserve any objects already present.

### Isolated vault permission check

Have the vault administrator provision a dedicated `VAULT_PROBE` directory and confirm that it uses the same storage policy as the vault. Run the check with the regular vault writer identity.

```bash
python3 -B deploy/archive.py probe "$VAULT_PROBE"
```

The probe creates two synthetic objects in a fresh `pointer-probe-*` subdirectory for that run. It tests in-place writes, truncation, append, replacement, and deletion, then reads back both objects. Success requires explicit permission denials for all mutations and matching read-back contents. A failure stops the check and leaves that run available for inspection.

Have the vault administrator read the retention mode and expiry for these two synthetic objects. In the same isolated directory, use the vault writer identity and the storage service's native interface to attempt to shorten retention on the synthetic objects. Record the explicit denial and confirm the expiry is unchanged. Keep the UTC time, identity alias, policy revision, synthetic object IDs, and results. Have the administrator handle probe artifacts under the isolated directory's policy. The local regression uses synthetic files and simulated permission responses. Verify the actual retention policy separately on the target storage.

---

## 2. Schema Upgrade Runbook (`V14 → V32`)

Flyway migrations live in [db/migrations/](../../../db/migrations) (**preserving skipped `V19`**) and match `schema` in `services/server/internal/platform/http.go`. Always block external writes, stop `web`/`api`/`worker`, take a verified manual backup, and then run migrations.

| Range | Key Changes & Operational Notes |
| --- | --- |
| **V14 → V15** | Locks `assessment` to backfill component search keys and build risk indexes (~10s for 510k rows, ~2× temporary space); size maintenance window & WAL on a replica first |
| **V15 → V22** | Introduces 3-account split (`APP_PGUSER` / `BACKUP_PGUSER`); triggers background advisory re-parse and matching; **re-import existing SBOMs** so OS source-package & epoch metadata are populated; `V22` briefly blocks CD deployment writes |
| **V22 → V28** | Adds v2 tables and matching performance indexes: `V23` (CI ingest tokens & source coordinates), `V24` (vulnerable surfaces & `ai.surface`), `V25` (`reachability_setting`, `agent` credentials, code-usage assessments & analysis jobs), `V26` (3-layer overview indexes), `V27` (vulnerability merge, SBOM job & revision matching indexes), `V28` (index for team component lists; blocks SBOM imports while it builds). Controlled analysis agent defaults to `off` |
| **V28 → V31** | V29 backfills image identities, V30 adds per-service environment overrides and V31 records remediation history. Leave automatic writes off while checking replay, manual verification and [rollback](ci-cd-and-agent-integration.md). |
| **V31 → V32** | V32 records the first complete write per outbound attempt. Leave historical timestamps unknown. For bundled databases, follow the [DBA migration procedure](../../../deploy/postgres-bootstrap.md) before switching the owner. |

**Rollback policy**: Never downgrade schema in place or delete the original data directory. Keep the original DB for inspection and restore the pre-upgrade dump into a fresh empty database.

---

## 3. Restore from Backup & Notification Reconciliation

On the recovery host, use read-only access to retrieve the dump and its `.sha256` file from the vault. Keep the original filenames in a new `RESTORE_SPOOL` writable only by the recovery operator. Set `BACKUP_FILE` and `DIGEST` from the same successful backup in the independent record. Verify the retrieved files using an absolute path.

```bash
python3 -B deploy/archive.py verify "${RESTORE_SPOOL:?}/${BACKUP_FILE:?}" "${DIGEST:?}"
```

`verify` checks both files, the original filename in the checksum file, and the trusted SHA-256. Record the successful filename and digest output and supply those same verified files to the restore service. If a file is missing, mismatched, or unreadable, stop and inspect the vault records.

Use the existing `pointer_compose` setup and restore into a new empty database. For external PostgreSQL, create an empty database first and skip starting `db`.

```bash
# 1. Stop services, record outage timestamp, create clean PGDATA_DIR
pointer_compose down
export PGDATA_DIR=/srv/pointer/db-restored
mkdir -m 700 "$PGDATA_DIR"

# 2. Start empty DB and restore (verifies SHA-256; refuses non-empty DB)
pointer_compose up -d --wait db
BACKUP_DIR="$RESTORE_SPOOL" pointer_compose run --rm --no-deps restore "$BACKUP_FILE"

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

Have an operator who did not write this guide exercise off-host recovery and verify the retention lock and master key version. Record the backup data point, outage, and recovery in UTC to calculate RPO and RTO. Reconcile pending, sent, and unknown deliveries and check that old sessions are invalid. For each migration stage, record the change in `pg_current_wal_lsn()`, lock waits, minimum free disk space, time with writes blocked, and recomputation time. Use a separate rollback approval only when the schema is unchanged and compatibility is proven. When restoring from backup, keep the original database and restore into an empty one.
