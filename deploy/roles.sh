#!/bin/sh
# Creates the accounts of the service and of the backup in the bundled database,
# or gives them their present password. The migration grants their rights.
set -eu

account() {
  [ -n "$2" ] || return 0
  [ -n "$3" ] || { echo "$1_PGPASSWORD is missing" >&2; exit 1; }
  [ "$2" != "$PGUSER" ] || { echo "$1_PGUSER must differ from PGUSER" >&2; exit 1; }
  # The password reaches neither the arguments nor the log of the server.
  ROLE="$2" SECRET="$3" psql -Xq -v ON_ERROR_STOP=1 <<'SQL'
\getenv role ROLE
\getenv secret SECRET
SET log_statement='none';
SET log_min_error_statement='panic';
SET log_min_duration_statement=-1;
SELECT format('CREATE ROLE %I',:'role') WHERE NOT EXISTS(SELECT FROM pg_roles WHERE rolname=:'role') \gexec
ALTER ROLE :"role" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'secret';
SQL
  echo "database role $2 ready"
}

for field in "${PGUSER:-}" "${PGPASSWORD:-}" "${APP_PGUSER:-}" "${APP_PGPASSWORD:-}" "${BACKUP_PGUSER:-}" "${BACKUP_PGPASSWORD:-}"; do
  [ -n "$field" ] || { echo "three database accounts required" >&2; exit 1; }
done
distinct() {
  [ "$1" != "$2" ] && [ "$1" != "$3" ] && [ "$2" != "$3" ]
}
distinct "$PGUSER" "$APP_PGUSER" "$BACKUP_PGUSER" &&
  distinct "$PGPASSWORD" "$APP_PGPASSWORD" "$BACKUP_PGPASSWORD" ||
  { echo "database accounts must be independent" >&2; exit 1; }
# A new database accepts connections only after its first start.
tries=60
until pg_isready -q; do
  tries=$((tries-1))
  [ "$tries" -gt 0 ] || { echo "The database does not answer" >&2; exit 1; }
  sleep 1
done
account APP "${APP_PGUSER:-}" "${APP_PGPASSWORD:-}"
account BACKUP "${BACKUP_PGUSER:-}" "${BACKUP_PGPASSWORD:-}"
