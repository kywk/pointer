-- Lists for one team and for the whole company at the size of the reference
-- load: 1,000 services with 5,000 components each.

-- Starts from the memberships of the reader instead of asking for every
-- service whether this reader may see it. The permissions stay the same.
CREATE INDEX service_owner ON service(owner_id);
CREATE OR REPLACE FUNCTION visible_services(viewer_id bigint)
RETURNS TABLE(id bigint, name text, project_id bigint, owner_id bigint, version bigint,
              can_manage boolean, can_deploy boolean, can_work boolean)
LANGUAGE sql STABLE AS $$
    WITH viewer AS (SELECT a.id, 'security_admin'=ANY(a.roles) AS security FROM account a WHERE a.id=viewer_id AND a.enabled)
    SELECT s.id, s.name, s.project_id, s.owner_id, s.version, p.owns, p.owns OR p.security, p.works OR p.security
    FROM (SELECT r.service_id, bool_or(r.security) AS security, bool_or(r.owns) AS owns, bool_or(r.works) AS works FROM (
        SELECT o.id AS service_id, false AS security, m.role='team_owner' AS owns, m.role IN ('team_owner','developer') AS works
         FROM viewer a JOIN membership m ON m.account_id=a.id JOIN service o ON o.owner_id=m.team_id
        UNION ALL SELECT g.service_id, false, false, m.role IN ('team_owner','developer')
         FROM viewer a JOIN membership m ON m.account_id=a.id JOIN service_grant g ON g.team_id=m.team_id
        UNION ALL SELECT o.id, true, false, false FROM viewer a JOIN service o ON a.security
    ) r GROUP BY r.service_id) p JOIN service s ON s.id=p.service_id
$$;

-- From an alert to the judgements of its vulnerability in one inventory.
CREATE INDEX assessment_judged ON assessment(revision_id, vulnerability_id) WHERE superseded_at IS NULL;
