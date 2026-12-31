#!/bin/sh
# The official image runs this on its socket-only server during initdb.
# Keep shell options local when the image sources this file.
(
  set -eu

  for role in "$OWNER_PGUSER" "$APP_PGUSER" "$BACKUP_PGUSER"; do
    case "$role" in
      ''|postgres|pg_*|[!a-z_]*|*[!a-z0-9_-]*)
        echo 'Use lowercase Pointer account names. postgres and pg_* are reserved.' >&2
        exit 1 ;;
    esac
    [ "${#role}" -le 63 ] || { echo 'Database account names must fit in 63 bytes' >&2; exit 1; }
  done
  case "$POSTGRES_DB" in
    template0|template1) echo 'Use a dedicated Pointer database' >&2; exit 1 ;;
  esac
  : "${OWNER_PGPASSWORD:?set PGPASSWORD}" "${APP_PGPASSWORD:?set APP_PGPASSWORD}" "${BACKUP_PGPASSWORD:?set BACKUP_PGPASSWORD}"
  if [ "$OWNER_PGPASSWORD" = "$APP_PGPASSWORD" ] || [ "$OWNER_PGPASSWORD" = "$BACKUP_PGPASSWORD" ] ||
     [ "$APP_PGPASSWORD" = "$BACKUP_PGPASSWORD" ]; then
    echo 'Database passwords must be independent' >&2
    exit 1
  fi

  psql -Xqw -v ON_ERROR_STOP=1 -h /var/run/postgresql -U "$POSTGRES_USER" -d "$POSTGRES_DB" <<'SQL'
\getenv database POSTGRES_DB
\getenv bootstrap POSTGRES_USER
\getenv owner OWNER_PGUSER
\getenv owner_password OWNER_PGPASSWORD
\getenv app APP_PGUSER
\getenv app_password APP_PGPASSWORD
\getenv backup BACKUP_PGUSER
\getenv backup_password BACKUP_PGPASSWORD
BEGIN;
SET LOCAL log_statement = 'none';
SET LOCAL log_min_error_statement = 'panic';
SET LOCAL log_min_duration_statement = -1;
CREATE ROLE :"owner" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'owner_password';
CREATE ROLE :"app" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'app_password';
CREATE ROLE :"backup" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'backup_password';
ALTER DATABASE :"database" OWNER TO :"owner";
ALTER ROLE :"bootstrap" PASSWORD NULL;
COMMIT;
SQL
)
