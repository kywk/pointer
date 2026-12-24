-- Older versions of the service could read a CVE or OSV record as "not
-- affected" although parts of it were unknown. The worker reads the current
-- revisions again in small steps. This holds the last document that it has
-- finished, and null when nothing is left to do.
ALTER TABLE source ADD COLUMN reparse_after bigint;
UPDATE source SET reparse_after=0 WHERE kind IN ('cve','osv');

ALTER TABLE job DROP CONSTRAINT job_kind_check;
ALTER TABLE job ADD CONSTRAINT job_kind_check CHECK (kind IN ('source.sync','source.reparse','sbom.import','match','ai.digest','bundle.import','retention.clean'));
CREATE UNIQUE INDEX job_reparse_active ON job(source_id) WHERE kind='source.reparse' AND state IN ('queued','running');

-- A version from which on the effect is unknown is not a fix.
CREATE OR REPLACE FUNCTION fixed_versions(otherwise text, spans jsonb) RETURNS text[] LANGUAGE sql IMMUTABLE AS $$
    SELECT ARRAY(SELECT DISTINCT fix FROM (
        SELECT CASE WHEN x->>'status'='affected' THEN x->>'before' WHEN otherwise='affected' AND x->>'status'='unaffected' THEN nullif(x->>'from','0') END AS fix
        FROM jsonb_array_elements(spans) x) f
        WHERE fix IS NOT NULL AND NOT EXISTS(SELECT FROM jsonb_array_elements(spans) y WHERE y->>'status'<>'unaffected' AND fix IN (y->>'from', y->>'exact')) ORDER BY 1)
$$;
