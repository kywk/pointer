-- Teams, projects and services can be renamed, handed over and disabled. A
-- disabled one keeps its history and takes nothing new.
ALTER TABLE team ADD COLUMN version bigint NOT NULL DEFAULT 1, ADD COLUMN disabled_at timestamptz;
ALTER TABLE project ADD COLUMN version bigint NOT NULL DEFAULT 1, ADD COLUMN disabled_at timestamptz;
ALTER TABLE service ADD COLUMN disabled_at timestamptz;

-- As before, but without disabled services.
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
    ) r GROUP BY r.service_id) p JOIN service s ON s.id=p.service_id AND s.disabled_at IS NULL
$$;

-- The lists of a disabled team rest until it returns.
CREATE OR REPLACE FUNCTION visible_watchlists(viewer bigint) RETURNS TABLE(id bigint, can_manage boolean) LANGUAGE sql STABLE AS $$
    SELECT w.id, w.account_id IS NOT NULL OR m.role='team_owner' FROM watchlist w
    LEFT JOIN membership m ON m.team_id=w.team_id AND m.account_id=viewer
    LEFT JOIN team t ON t.id=w.team_id
    WHERE w.deleted_at IS NULL AND (w.account_id=viewer OR m.account_id IS NOT NULL) AND t.disabled_at IS NULL
$$;

-- The team that takes over a service has to hear about its critical alerts.
ALTER TABLE notice DROP CONSTRAINT notice_event_check;
ALTER TABLE notice ADD CONSTRAINT notice_event_check CHECK (event IN ('opened','raised','scope_changed','expired','transferred'));

-- As before, but a team no longer receives what waited for it once all the
-- unfinished alerts of a message belong to services of other teams.
CREATE OR REPLACE FUNCTION delivery_obstacle(wanted bigint) RETURNS text LANGUAGE sql STABLE AS $$
    SELECT CASE
        WHEN d.channel='mail' AND s.mail IS NULL OR d.channel='slack' AND s.slack_credential_id IS NULL THEN 'channel_off'
        WHEN n.kind='alert' AND NOT EXISTS(SELECT FROM notification_alert x JOIN alert a ON a.id=x.alert_id WHERE x.notification_id=n.id AND a.closed_at IS NULL)
          OR n.kind='reminder' AND NOT EXISTS(SELECT FROM notification_alert x JOIN alert a ON a.id=x.alert_id WHERE x.notification_id=n.id AND a.state='open') THEN 'no_longer_needed'
        WHEN n.kind<>'test' AND NOT EXISTS(SELECT FROM audience_targets(n.audience_id,n.owners) t WHERE t.channel=d.channel AND t.target=d.target)
          OR n.kind IN ('alert','reminder') AND EXISTS(SELECT FROM audience g WHERE g.id=n.audience_id AND g.kind='team' AND NOT EXISTS(
            SELECT FROM notification_alert x JOIN alert a ON a.id=x.alert_id JOIN service o ON o.id=a.service_id
            WHERE x.notification_id=n.id AND a.closed_at IS NULL AND o.owner_id=g.team_id)) THEN 'not_a_recipient'
    END FROM delivery d JOIN notification n ON n.id=d.notification_id CROSS JOIN notification_setting s WHERE d.id=wanted
$$;
