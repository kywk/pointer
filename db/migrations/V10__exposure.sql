-- One piece of software across versions. Every inventory that lists it points
-- here, so that a search does not have to read millions of occurrences.
CREATE TABLE software (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    identity text NOT NULL UNIQUE,
    name text NOT NULL
);
INSERT INTO software(identity,name) SELECT DISTINCT ON (identity) identity,name FROM component_occurrence ORDER BY identity,id;
ALTER TABLE component_occurrence ADD COLUMN software_id bigint REFERENCES software;
UPDATE component_occurrence c SET software_id=s.id FROM software s WHERE s.identity=c.identity;
ALTER TABLE component_occurrence ALTER COLUMN software_id SET NOT NULL;
CREATE INDEX component_software ON component_occurrence(software_id, revision_id);

CREATE INDEX service_project ON service(project_id);

-- One shortest way from the application to a component, without the component
-- itself. It is null when the inventory does not say what brings it in.
CREATE FUNCTION dependency_path(occurrence bigint) RETURNS jsonb LANGUAGE sql STABLE AS $$
    WITH RECURSIVE up AS (
        SELECT id,name,version,depth FROM component_occurrence WHERE id=occurrence AND depth IS NOT NULL
        UNION ALL
        SELECT n.* FROM up CROSS JOIN LATERAL (
            SELECT p.id,p.name,p.version,p.depth FROM dependency_edge e JOIN component_occurrence p ON p.id=e.parent_id
            WHERE e.child_id=up.id AND p.depth=up.depth-1 ORDER BY p.id LIMIT 1) n
    ) SELECT jsonb_agg(jsonb_build_object('id',id,'name',name,'version',version) ORDER BY depth) FILTER (WHERE id<>occurrence) FROM up
$$;

-- What the present judgements say about one component of one inventory.
CREATE FUNCTION component_risk(occurrence bigint) RETURNS jsonb LANGUAGE sql STABLE AS $$
    SELECT jsonb_build_object('confirmed',count(*) FILTER (WHERE verdict='confirmed'),'suspected',count(*) FILTER (WHERE verdict='suspected'),
        'score',max(score) FILTER (WHERE verdict='confirmed'),'kev',coalesce(bool_or(kev) FILTER (WHERE verdict='confirmed'),false))
    FROM assessment WHERE component_id=occurrence AND superseded_at IS NULL AND vulnerability_id IS NOT NULL
$$;

-- Component classes that a judged inventory leaves out. A vulnerability that
-- is absent from them may still be there.
CREATE FUNCTION missing_classes(revision bigint) RETURNS text[] LANGUAGE sql STABLE AS $$
    WITH unlisted AS (SELECT category,reason FROM assessment
        WHERE revision_id=revision AND superseded_at IS NULL AND vulnerability_id IS NULL AND component_id IS NULL)
    SELECT coalesce((SELECT array_agg(category) FROM unlisted WHERE reason='not_listed'),'{}')||
        CASE WHEN EXISTS(SELECT FROM unlisted WHERE reason='no_dependency_graph')
            AND NOT EXISTS(SELECT FROM component_occurrence WHERE revision_id=revision AND category='unlinked')
        THEN '{direct,indirect,unlinked}'::text[] ELSE '{}' END
$$;
