-- Which moments still decide what is known about a build, so that a report does
-- not read the whole history of its environment. Reports of the same kind only
-- matter through the newest one. The state still follows from the reports.
CREATE TABLE deployment_fact (
    environment_id bigint NOT NULL REFERENCES environment,
    build_name text NOT NULL,
    source text NOT NULL,
    removed boolean NOT NULL,
    -- The report before it at the same moment said the opposite.
    disputed boolean NOT NULL,
    counted boolean NOT NULL,
    image_digest text NOT NULL, -- Empty when unknown.
    first_at timestamptz NOT NULL,
    latest_at timestamptz NOT NULL,
    PRIMARY KEY(environment_id, build_name, source, removed, disputed, counted, image_digest)
);
CREATE INDEX deployment_fact_latest ON deployment_fact(environment_id, latest_at);
-- Finds the newest complete listing and the last CD report before a moment.
CREATE INDEX deployment_report_newest ON deployment_report(environment_id, source, complete, observed_at);

-- Complete listings are read directly and leave no facts.
CREATE FUNCTION record_deployment_facts(reports bigint[]) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO deployment_fact AS f
    SELECT r.environment_id, m.build_name, r.source, g.removed, coalesce(p.removed<>g.removed,false), m.instances IS NOT NULL,
        coalesce(m.image_digest,''), min(r.observed_at), max(r.observed_at)
    FROM deployment_report r JOIN deployment_member m ON m.report_id=r.id
    CROSS JOIN LATERAL (SELECT coalesce(r.action='remove',m.instances=0,false) AS removed) g
    LEFT JOIN LATERAL (SELECT coalesce(o.action='remove',n.instances=0,false) AS removed
        FROM deployment_report o JOIN deployment_member n ON n.report_id=o.id AND n.build_name=m.build_name
        WHERE o.environment_id=r.environment_id AND o.observed_at=r.observed_at AND NOT o.complete AND o.id<r.id ORDER BY o.id DESC LIMIT 1) p ON true
    WHERE r.id=ANY(reports) AND NOT r.complete
    GROUP BY 1,2,3,4,5,6,7
    ON CONFLICT (environment_id, build_name, source, removed, disputed, counted, image_digest)
        DO UPDATE SET first_at=least(f.first_at,excluded.first_at), latest_at=greatest(f.latest_at,excluded.latest_at);
    -- Two known images already prove a contradiction. Without this limit a build name
    -- that is used for every new image would collect facts forever. The first
    -- report stays, because it decides whether a removal lists a version.
    DELETE FROM deployment_fact f USING (
        SELECT ctid AS row, first_at>min(first_at) OVER (PARTITION BY environment_id, build_name) AS later,
            row_number() OVER (PARTITION BY environment_id, build_name, source, removed, disputed, counted, image_digest='' ORDER BY latest_at DESC) AS place
        FROM deployment_fact WHERE (environment_id, build_name) IN (SELECT r.environment_id, m.build_name
            FROM deployment_report r JOIN deployment_member m ON m.report_id=r.id WHERE r.id=ANY(reports) AND NOT r.complete)) old
    WHERE f.ctid=old.row AND old.later AND old.place>2;
END $$;

CREATE FUNCTION deployment_member_facts() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM record_deployment_facts(ARRAY(SELECT DISTINCT report_id FROM added));
    RETURN NULL;
END $$;
-- A trigger also covers a server of the previous version that still runs while
-- this migration is applied.
CREATE TRIGGER deployment_member_facts AFTER INSERT ON deployment_member
    REFERENCING NEW TABLE AS added FOR EACH STATEMENT EXECUTE FUNCTION deployment_member_facts();

SELECT record_deployment_facts(ARRAY(SELECT id FROM deployment_report WHERE NOT complete));
