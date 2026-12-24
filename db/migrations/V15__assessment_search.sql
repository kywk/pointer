-- Occurrences are immutable. Keep the occurrence's own name (which can
-- differ from the catalog name) and software id with its judgements.
ALTER TABLE assessment
    ADD COLUMN component_name_lower text,
    ADD COLUMN software_id bigint;

UPDATE assessment a
SET component_name_lower = lower(o.name), software_id = o.software_id
FROM component_occurrence o WHERE o.id = a.component_id;

-- This covers both ordinary judgements and missing-identity gaps. An
-- inventory-level gap has no component and neither search key.
CREATE FUNCTION assessment_search_keys() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    SELECT lower(name), software_id INTO STRICT NEW.component_name_lower, NEW.software_id
    FROM component_occurrence WHERE id = NEW.component_id;
    RETURN NEW;
END
$$;

CREATE TRIGGER assessment_search_keys BEFORE INSERT ON assessment
    FOR EACH ROW WHEN (NEW.component_id IS NOT NULL)
    EXECUTE FUNCTION assessment_search_keys();

CREATE INDEX assessment_risk_software ON assessment(software_id, revision_id)
    INCLUDE (vulnerability_id, verdict, score, kev)
    WHERE superseded_at IS NULL AND verdict IN ('confirmed','suspected') AND category <> 'subject';
