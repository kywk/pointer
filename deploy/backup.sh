#!/bin/sh
# Runs in the backup container. Without arguments it copies the database at the
# times in BACKUP_AT. "now" copies it once. "restore FILE" fills an empty one.
set -eu
umask 077
cd /backups
sql() { psql -XqAt -v ON_ERROR_STOP=1 "$@"; }

backup() (
  timestamp=$(date -u +%Y%m%dT%H%M%SZ) || exit 1
  file="pointer-$timestamp.dump"
  lock=.backup.lock
  if ! mkdir "$lock"; then
    echo "backup already running or lock unavailable" >&2
    exit 1
  fi
  staged="$lock/$file"
  trap 'rm -f "$staged" "$staged.sha256" && rmdir "$lock"' 0
  trap 'exit 1' HUP INT TERM

  for suffix in "" .partial .sha256; do
    if [ -e "$file$suffix" ] || [ -L "$file$suffix" ]; then
      echo "backup name collision" >&2
      exit 1
    fi
  done
  # Only the writer holding the lock can retire interrupted runs. Its new row
  # is included in the dump so recovery can determine the age of the copy.
  id=$(sql -v file="$file" <<'SQL'
BEGIN;
UPDATE backup_run SET state='failed',finished_at=now() WHERE state='running';
INSERT INTO backup_run(file) VALUES (:'file') RETURNING id;
COMMIT;
SQL
  ) || exit 1
  case "$id" in ''|*[!0-9]*) echo "missing backup run ID" >&2; exit 1 ;; esac

  # Link the closed files into the spool without replacing any existing name.
  # The dump appears last. A failure can leave published names for inspection.
  if pg_dump --format=custom --compress=6 --file="$staged" && pg_restore --list "$staged" > /dev/null &&
    checksum=$(sha256sum "$staged") && size=$(stat -c %s "$staged") &&
    digest=${checksum%% *} && printf '%s  %s\n' "$digest" "$file" > "$staged.sha256" &&
    ln "$staged.sha256" . && ln "$staged" . && sync &&
    sql -c "UPDATE backup_run SET state='succeeded',finished_at=now(),size=$size,digest='$digest' WHERE id=$id AND state='running'"; then
    # Retention belongs to the independent archive administrator.
    echo "backup $file completed"
  else
    sql -c "UPDATE backup_run SET state='failed',finished_at=now() WHERE id=$id AND state='running'" || true
    echo "backup failed" >&2
    exit 1
  fi
)

# The last planned time that has passed, in the time zone of the company.
due() {
  sql -v at="${BACKUP_AT:-02:30,14:30}" <<'SQL'
WITH zone AS (SELECT time_zone AS name FROM notification_setting),
 planned AS (SELECT max(t) AS at FROM zone,unnest(string_to_array(:'at',',')) clock,generate_series(0,1) back,
  LATERAL (SELECT ((now() AT TIME ZONE name)::date-back+trim(clock)::time) AT TIME ZONE name AS t) x WHERE t<=now())
SELECT NOT EXISTS(SELECT FROM backup_run,planned WHERE state='succeeded' AND started_at>=planned.at);
SQL
}

restore() {
  file=$(basename "$1")
  test -f "$file" && test -f "$file.sha256" || { echo "$file or its .sha256 is missing" >&2; exit 1; }
  echo "$file" | grep -Eq '^pointer-[0-9]{8}T[0-9]{6}Z[.]dump$' || exit 1
  test ! -L "$file" && test ! -L "$file.sha256" || exit 1
  if ! actual=$(sha256sum "$file") || ! recorded=$(cat "$file.sha256") || [ "$actual" != "$recorded" ]; then
    echo "checksum mismatch or unreadable backup" >&2
    exit 1
  fi
  if [ "$(sql -c "SELECT has_schema_privilege('public','CREATE')")" != t ]; then
    echo "This account cannot create tables. Use the restore service, which connects as the owner" >&2
    exit 1
  fi
  if [ "$(sql -c "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'")" != 0 ]; then
    echo "The database is not empty. Restore into a new one" >&2
    exit 1
  fi
  pg_restore --exit-on-error --single-transaction --no-owner --no-privileges --dbname="$PGDATABASE" "$file"
  # An owner who is no superuser would get a warning for each shared catalog.
  sql -c "SET client_min_messages=error" -c ANALYZE
  echo "restored data of $(sql -c "SELECT to_char(started_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') FROM backup_run ORDER BY id DESC LIMIT 1")"
  echo "Now run migrate and pointer recover before the service starts"
}

case "${1:-schedule}" in
  now) backup ;;
  restore) restore "${2:?usage: restore FILE}" ;;
  schedule)
    trap 'exit 0' TERM INT
    while :; do
      if [ "$(due 2>/dev/null || true)" = t ]; then backup || sleep 840 & wait $! || true; fi
      sleep 60 & wait $!
    done ;;
  *) echo "usage: backup.sh [now|restore FILE]" >&2; exit 1 ;;
esac
