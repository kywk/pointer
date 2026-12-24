-- How often a job used up all its attempts, and whether the administrators
-- know. A failed comparison leaves inventories unjudged, so it is repeated.
ALTER TABLE job ADD COLUMN failures int NOT NULL DEFAULT 0;
ALTER TABLE job ADD COLUMN reported boolean NOT NULL DEFAULT false;
UPDATE job SET failures=1 WHERE kind='match' AND state='failed';
CREATE INDEX job_unmatched ON job((payload->>'revision')) WHERE kind='match' AND state IN ('queued','running','failed');
CREATE INDEX sbom_unmatched ON sbom_revision(id) WHERE matched_at IS NULL;

ALTER TABLE notification DROP CONSTRAINT notification_kind_check;
ALTER TABLE notification ADD CONSTRAINT notification_kind_check CHECK (kind IN ('alert','reminder','daily','weekly','channel','source','test','watch','warning','backup','recovery','matching'));

-- Whether the absence of alerts means anything for these services. A failed
-- advisory concerns every inventory, since nobody knows which ones it names.
CREATE FUNCTION comparison_state(services bigint[]) RETURNS text LANGUAGE sql STABLE AS $$
    WITH used AS (SELECT r.id, r.matched_at FROM build b JOIN sbom_revision r ON r.id=b.revision_id WHERE b.service_id=ANY(services))
    SELECT CASE
        WHEN NOT EXISTS(SELECT FROM used) THEN 'missing'
        WHEN EXISTS(SELECT FROM job j WHERE j.kind='match' AND j.state IN ('queued','running','failed') AND j.failures>0
          AND (j.payload->>'revision' IS NULL OR j.payload->>'revision' IN (SELECT id::text FROM used WHERE matched_at IS NULL))) THEN 'failed'
        WHEN EXISTS(SELECT FROM used WHERE matched_at IS NULL) THEN 'pending'
        ELSE 'done' END
$$;
