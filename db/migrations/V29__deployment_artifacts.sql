-- Old writers supply only image_digest. Unknown identities stay NULL.
CREATE FUNCTION normalize_image_artifact() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.image_digest IS NOT NULL AND NEW.artifact_type IS NULL AND NEW.artifact_digest IS NULL THEN
        NEW.artifact_type := 'image';
        NEW.artifact_digest := NEW.image_digest;
    END IF;
    RETURN NEW;
END $$;

DO $$
DECLARE
    target text;
BEGIN
    FOREACH target IN ARRAY ARRAY['build','deployment_member','deployed_version'] LOOP
        EXECUTE format('ALTER TABLE %I ADD COLUMN artifact_type text, ADD COLUMN artifact_digest text',target);
        EXECUTE format('UPDATE %I SET artifact_type=''image'',artifact_digest=image_digest WHERE image_digest IS NOT NULL',target);
        EXECUTE format($sql$ALTER TABLE %I ADD CHECK (
            (artifact_type IS NULL) = (artifact_digest IS NULL)
            AND artifact_type IN ('image','jar','war','archive','package','binary')
            AND artifact_digest ~ '^sha256:[0-9a-f]{64}$'
            AND image_digest IS NOT DISTINCT FROM CASE WHEN artifact_type='image' THEN artifact_digest END
        )$sql$,target);
        EXECUTE format('CREATE TRIGGER normalize_image BEFORE INSERT OR UPDATE OF image_digest ON %I
            FOR EACH ROW EXECUTE FUNCTION normalize_image_artifact()',target);
    END LOOP;
END $$;

ALTER TABLE deployment_member ADD COLUMN deployed_at timestamptz;
ALTER TABLE deployed_version ADD COLUMN deployed_at timestamptz;

-- Keep V22 image keys and the empty unknown key. Prefix other digests with
-- their type so the bounded history retains conflicting artifacts separately.
ALTER TABLE deployment_fact RENAME COLUMN image_digest TO artifact_key;
CREATE OR REPLACE FUNCTION record_deployment_facts(reports bigint[]) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO deployment_fact AS f
    SELECT r.environment_id, m.build_name, r.source, g.removed, coalesce(p.removed<>g.removed,false), m.instances IS NOT NULL,
        coalesce(m.image_digest,m.artifact_type||':'||m.artifact_digest,''), min(r.observed_at), max(r.observed_at)
    FROM deployment_report r JOIN deployment_member m ON m.report_id=r.id
    CROSS JOIN LATERAL (SELECT coalesce(r.action='remove',m.instances=0,false) AS removed) g
    LEFT JOIN LATERAL (SELECT coalesce(o.action='remove',n.instances=0,false) AS removed
        FROM deployment_report o JOIN deployment_member n ON n.report_id=o.id AND n.build_name=m.build_name
        WHERE o.environment_id=r.environment_id AND o.observed_at=r.observed_at AND NOT o.complete AND o.id<r.id ORDER BY o.id DESC LIMIT 1) p ON true
    WHERE r.id=ANY(reports) AND NOT r.complete
    GROUP BY 1,2,3,4,5,6,7
    ON CONFLICT (environment_id, build_name, source, removed, disputed, counted, artifact_key)
        DO UPDATE SET first_at=least(f.first_at,excluded.first_at), latest_at=greatest(f.latest_at,excluded.latest_at);
    -- Two known artifacts already prove a contradiction. Without this limit a build name
    -- that is used for every new artifact would collect facts forever. The first
    -- report stays, because it decides whether a removal lists a version.
    DELETE FROM deployment_fact f USING (
        SELECT ctid AS row, first_at>min(first_at) OVER (PARTITION BY environment_id, build_name) AS later,
            row_number() OVER (PARTITION BY environment_id, build_name, source, removed, disputed, counted, artifact_key='' ORDER BY latest_at DESC) AS place
        FROM deployment_fact WHERE (environment_id, build_name) IN (SELECT r.environment_id, m.build_name
            FROM deployment_report r JOIN deployment_member m ON m.report_id=r.id WHERE r.id=ANY(reports) AND NOT r.complete)) old
    WHERE f.ctid=old.row AND old.later AND old.place>2;
END $$;
