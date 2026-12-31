#!/bin/sh
# Check the three accounts of the bundled database before running Flyway.
# Account provisioning on an existing data directory belongs to the DBA.
set -eu

for field in "${PGUSER:-}" "${PGPASSWORD:-}" "${APP_PGUSER:-}" "${APP_PGPASSWORD:-}" "${BACKUP_PGUSER:-}" "${BACKUP_PGPASSWORD:-}"; do
  [ -n "$field" ] || { echo "three database accounts required" >&2; exit 1; }
done
distinct() {
  [ "$1" != "$2" ] && [ "$1" != "$3" ] && [ "$2" != "$3" ]
}
distinct "$PGUSER" "$APP_PGUSER" "$BACKUP_PGUSER" &&
  distinct "$PGPASSWORD" "$APP_PGPASSWORD" "$BACKUP_PGPASSWORD" ||
  { echo "database accounts must be independent" >&2; exit 1; }

query() { PGCONNECT_TIMEOUT=5 psql -XqAtw -v ON_ERROR_STOP=1 "$@"; }

if [ "$(query -c "SELECT pg_get_userbyid(datdba)=current_user AND has_schema_privilege('public','CREATE')
                 FROM pg_database WHERE datname=current_database()")" != t ]; then
  echo 'PGUSER must be able to log in as the database owner and create objects in public' >&2
  exit 1
fi

account() {
  if [ "$(PGUSER="$2" PGPASSWORD="$3" query <<'SQL'
SELECT NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
       AND NOT pg_has_role(pg_roles.oid, datdba, 'MEMBER')
FROM pg_roles JOIN pg_database ON datname=current_database()
WHERE rolname=current_user;
SQL
)" != t ]; then
    echo "$1 database account must be able to log in with limited rights. Check it with the DBA." >&2
    exit 1
  fi
}

account APP "$APP_PGUSER" "$APP_PGPASSWORD"
account BACKUP "$BACKUP_PGUSER" "$BACKUP_PGPASSWORD"
echo 'database accounts ready'
