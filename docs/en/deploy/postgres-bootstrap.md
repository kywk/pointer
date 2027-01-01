# Separate accounts for new bundled PostgreSQL databases and migration of old ones

English | [繁體中文](../../../deploy/postgres-bootstrap.md)

## The three accounts of a new database

| Account | Purpose |
| --- | --- |
| `PGUSER`/`PGPASSWORD` | Owner of the database and application objects, used by Flyway, restores and read-only checks. Its rights are limited to owning the database. It is not a superuser and cannot create databases, manage roles, replicate or bypass row-level security. |
| `APP_PGUSER`/`APP_PGPASSWORD` | Used by the API and the Worker. After migration it can read and write business data and has restricted write access to the audit log. |
| `BACKUP_PGUSER`/`BACKUP_PGPASSWORD` | Used by backups. After migration it can read data and write backup records. |

Use three separate sets of credentials. New databases keep `postgres` for administration inside the container. Name the three Pointer accounts with lowercase letters, digits, underscores and hyphens, and avoid `postgres` and names that start with `pg_`.

For an empty `PGDATA_DIR`, the PostgreSQL image creates the three accounts and hands over database ownership on a temporary server that only listens on a Unix socket. `postgres` is managed through peer authentication of the operating system account with the same name in the container, and TCP uses SCRAM on new databases. The image reads a one-time password during initialization, and the script clears the password of that role before TCP opens. The database health check relies on a TCP login as `PGUSER`. V15 drills and `restore --no-deps` can use the owner before the `roles` service has run.

`roles` verifies the three logins and their role permissions. The DBA handles account separation and rotation. For a new database, open a local administration session with `pointer_compose exec -u postgres db psql -X -U postgres -d "$PGDATABASE"`, rotate the role with `\password`, and then update the managed settings. Existing data directories keep the administration and authentication of the original database.

## Move an existing database into a new one with separate accounts

An existing `PGDATA_DIR` skips initialization. If the original `PGUSER` is a superuser, the DBA manages its rights. To switch to an owner with fewer rights, move to a new bundled database with a logical backup. For an in-place version upgrade only, the DBA must first confirm that the three accounts exist, can sign in and fit their purpose. Every Flyway migration grants object permissions to the application and backup accounts again.

1. Rehearse in an isolated copy. Note the original version, data directory, interruption time and reconciliation baseline. Close traffic and stop the API, the Worker and every other source of writes. Run `pointer_compose exec -T backup /bin/sh /backup.sh now` with the backup service of the old version, and check the `.dump`, the SHA-256 file and the backup time. The original deployment keeps the existing `MASTER_KEY`. Keep the original database and the old deployment files for a fallback.
2. With the approved version, set a new `PGDATA_DIR` and the three accounts. Choose an absolute path that did not exist before, apart from the old database, backups and mount directories. If the old account is named `postgres`, just set the new owner account. The restore creates objects as the target owner. Keep the verified `BACKUP_DIR`, and rehearse in a separate Compose project.

   ```bash
   export PGDATA_DIR=/srv/pointer/db-owner-separated
   mkdir -m 700 "$PGDATA_DIR"
   candidate_compose() {
     docker compose --env-file /dev/null -p pointer-owner-cutover \
       -f deploy/compose.yaml -f deploy/postgres.yaml "$@"
   }
   candidate_compose up -d --wait db
   candidate_compose run --rm --no-deps -T restore "$dump"
   candidate_compose run --rm -T migrate
   ```

   Set `dump` to the backup file name verified in step 1. The restore checks the digest, requires an empty database and uses `--no-owner --no-privileges`. The initialization of the new database creates the roles, and the migration rebuilds the object grants when it finishes.
3. Run read-only checks with the same owner credentials used for migration and restore. Confirm that the database belongs to `PGUSER` and that the permission columns below are `f`. Compare the cluster identifier, the target version in `flyway_schema_history` and the row counts of key data.

   ```bash
   candidate_compose run --rm --no-deps -T --entrypoint psql restore -Xw -v ON_ERROR_STOP=1 <<'SQL'
   BEGIN READ ONLY;
   SELECT current_user, pg_get_userbyid(datdba) AS database_owner,
          rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
   FROM pg_roles JOIN pg_database ON datname=current_database()
   WHERE rolname=current_user;
   SELECT system_identifier FROM pg_control_system();
   SELECT version, success FROM flyway_schema_history ORDER BY installed_rank DESC LIMIT 1;
   COMMIT;
   SQL
   ```

4. Check the grants with the app and backup accounts. The app can add audit entries but not delete them. The backup account can read business data and run backups but cannot write business data. Follow the usual restore procedure: run `recover` with the original `MASTER_KEY`, and check pending notifications, sign-in and sources. After every check is done, switch over through the approved release process. [Backup and recovery guide](../guides/backup-and-recovery.md)
5. If anything fails before the switch, keep writes stopped and keep the target database for inspection. After an interrupted initialization, the image may already have written `PG_VERSION`, so choose a new path for the next rehearsal. To fall back, use the old version and old database that you kept. If the new database already accepted writes after the switch, block traffic first and let the DBA reconcile before choosing a recovery point.

## Flyway connection settings

Redgate has deprecated `initSql`. The general replacement is the `afterConnect` callback. Pointer uses the `options` property of pgJDBC and sets `pointer.app` and `pointer.backup` on every connection through `FLYWAY_JDBC_PROPERTIES_options`. The values contain only role names. The existing `afterMigrate.sql` reads these two values directly, also in runs without new migrations after a restore. An overlay file for an external private CA can override `FLYWAY_URL` as usual. [Flyway on initSql](https://documentation.red-gate.com/flyway/reference/configuration/environments-namespace/environment-init-sql-setting) [Flyway JDBC properties](https://documentation.red-gate.com/fd/environment-jdbc-properties-namespace-277578928.html) [pgJDBC connection options](https://jdbc.postgresql.org/documentation/use/)
