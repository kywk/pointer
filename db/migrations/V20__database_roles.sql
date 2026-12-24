-- The service may add audit events and update their result, but not remove any.
-- Only this function does, and only beyond the limit of at least 90 days.
-- It runs as the owner, so every name is fixed. See afterMigrate.sql for who
-- may call it.
CREATE FUNCTION remove_audit_events(batch int) RETURNS bigint LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    WITH old AS (DELETE FROM public.audit_event WHERE id IN (SELECT id FROM public.audit_event
        WHERE happened_at<now()-(SELECT audit FROM public.retention_setting)*interval '1 day' LIMIT batch) RETURNING id)
    SELECT count(*) FROM old
$$;
-- The removal of a job looks for the inventory that it brought.
CREATE INDEX sbom_revision_job ON sbom_revision(job_id);
