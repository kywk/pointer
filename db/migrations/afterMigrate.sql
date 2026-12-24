-- Flyway runs this after every migration run, also when nothing was new. So new
-- tables, a restored copy and accounts that were added later get their rights.
-- The names come from the connection. Without them one account does everything.
DO $$
DECLARE
    app text := nullif(nullif(current_setting('pointer.app',true),''),current_user);
    backup text := nullif(nullif(current_setting('pointer.backup',true),''),current_user);
    account text;
BEGIN
    REVOKE EXECUTE ON FUNCTION remove_audit_events(int) FROM PUBLIC;
    FOREACH account IN ARRAY array_remove(ARRAY[app,backup],NULL) LOOP
        IF NOT EXISTS(SELECT FROM pg_roles WHERE rolname=account) THEN
            RAISE EXCEPTION 'The database role % does not exist. Create it before the migration',account;
        END IF;
        -- Databases from before PostgreSQL 15 let everybody create tables.
        IF has_schema_privilege(account,'public','CREATE') THEN
            REVOKE CREATE ON SCHEMA public FROM PUBLIC;
        END IF;
        EXECUTE format('GRANT USAGE ON SCHEMA public TO %I',account);
    END LOOP;
    IF app IS NULL THEN
        RAISE WARNING 'APP_PGUSER is not set. The service runs as the owner of the database and could change audit events';
    ELSE
        EXECUTE format('GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO %I',app);
        EXECUTE format('GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA public TO %I',app);
        -- An import of a bundle refreshes the statistics. Older servers skip that.
        IF current_setting('server_version_num')::int>=170000 THEN
            EXECUTE format('GRANT MAINTAIN ON ALL TABLES IN SCHEMA public TO %I',app);
        END IF;
        EXECUTE format('REVOKE ALL ON audit_event,flyway_schema_history FROM %I',app);
        -- Repeated refusals of a deployment are counted in the result of one event.
        EXECUTE format('GRANT SELECT,INSERT,UPDATE(result) ON audit_event TO %I',app);
        EXECUTE format('GRANT SELECT ON flyway_schema_history TO %I',app);
        EXECUTE format('GRANT EXECUTE ON FUNCTION remove_audit_events(int) TO %I',app);
    END IF;
    IF backup IS NULL THEN
        RAISE WARNING 'BACKUP_PGUSER is not set. The backup runs as the owner of the database';
    ELSE
        EXECUTE format('GRANT SELECT ON ALL TABLES IN SCHEMA public TO %I',backup);
        EXECUTE format('GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO %I',backup);
        -- Every copy carries the row of its own backup.
        EXECUTE format('GRANT INSERT,UPDATE ON backup_run TO %I',backup);
    END IF;
    -- A superuser or a member of the owner would keep every right.
    FOREACH account IN ARRAY array_remove(ARRAY[app,backup],NULL) LOOP
        IF has_schema_privilege(account,'public','CREATE') OR has_table_privilege(account,'audit_event','UPDATE,DELETE,TRUNCATE') THEN
            RAISE EXCEPTION 'The database role % has more rights than it may have. Use one that is neither a superuser nor a member of the owner',account;
        END IF;
    END LOOP;
END $$;
