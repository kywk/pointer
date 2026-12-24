-- How long data is kept, in days. The structured vulnerability records, the
-- inventory in force and deployment evidence have no limit.
CREATE TABLE retention_setting (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    version bigint NOT NULL DEFAULT 1,
    inventories int NOT NULL DEFAULT 730 CHECK (inventories BETWEEN 30 AND 36500),
    articles int NOT NULL DEFAULT 180 CHECK (articles BETWEEN 1 AND 36500), -- The text of news.
    digests int NOT NULL DEFAULT 1095 CHECK (digests BETWEEN 30 AND 36500), -- Titles, links and summaries of news.
    alerts int NOT NULL DEFAULT 1825 CHECK (alerts BETWEEN 90 AND 36500),
    audit int NOT NULL DEFAULT 1095 CHECK (audit BETWEEN 90 AND 36500),
    notifications int NOT NULL DEFAULT 365 CHECK (notifications BETWEEN 30 AND 36500),
    runs int NOT NULL DEFAULT 90 CHECK (runs BETWEEN 7 AND 36500),
    -- A new installation, or an upgrade, leaves a day to look at the limits.
    next_run timestamptz NOT NULL DEFAULT now()+interval '1 day'
);
INSERT INTO retention_setting DEFAULT VALUES;
-- What the publisher allows for the text of its news, if it is not the rule.
ALTER TABLE source ADD COLUMN article_days int CHECK (article_days BETWEEN 1 AND 36500);

-- An audit or an investigation needs the data of a service, or of one build.
CREATE TABLE retention_hold (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    service_id bigint NOT NULL REFERENCES service,
    build_id bigint REFERENCES build,
    reason text NOT NULL,
    created_by bigint NOT NULL REFERENCES account,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    released_by bigint REFERENCES account,
    released_at timestamptz,
    CHECK ((released_by IS NULL) = (released_at IS NULL))
);
CREATE INDEX retention_hold_service ON retention_hold(service_id) WHERE released_at IS NULL;

-- Why the inventories of a build must stay, whatever their age.
CREATE FUNCTION build_needed(wanted bigint) RETURNS text LANGUAGE sql STABLE AS $$
    SELECT CASE
        WHEN EXISTS(SELECT FROM retention_hold h WHERE h.service_id=b.service_id AND (h.build_id IS NULL OR h.build_id=b.id)
            AND h.released_at IS NULL AND (h.expires_at IS NULL OR h.expires_at>now())) THEN 'hold'
        WHEN EXISTS(SELECT FROM environment e JOIN deployed_version d ON d.environment_id=e.id WHERE e.service_id=b.service_id AND d.build_name=b.name) THEN 'deployed'
        WHEN EXISTS(SELECT FROM alert a WHERE a.build_id=b.id AND a.closed_at IS NULL)
            OR EXISTS(SELECT FROM alert_version v JOIN alert a ON a.id=v.alert_id WHERE v.build_id=b.id AND a.closed_at IS NULL) THEN 'alert'
        WHEN b.id=(SELECT id FROM build WHERE service_id=b.service_id AND revision_id IS NOT NULL ORDER BY historical, id DESC LIMIT 1) THEN 'latest'
    END FROM build b WHERE b.id=wanted
$$;

ALTER TABLE job DROP CONSTRAINT job_kind_check;
ALTER TABLE job ADD CONSTRAINT job_kind_check CHECK (kind IN ('source.sync','sbom.import','match','ai.digest','bundle.import','retention.clean'));
CREATE UNIQUE INDEX job_retention_active ON job(kind) WHERE kind='retention.clean' AND state IN ('queued','running');
-- A run record lives shorter than the facts it brought.
ALTER TABLE assessment DROP CONSTRAINT assessment_job_id_fkey;
ALTER TABLE document_revision DROP CONSTRAINT document_revision_job_id_fkey;
CREATE INDEX fetch_run_job ON fetch_run(job_id);
-- A review stays in force for later builds after its first judgement is gone.
ALTER TABLE assessment_review ALTER COLUMN assessment_id DROP NOT NULL;
-- Rows that point at what is removed must be found without reading everything.
CREATE INDEX assessment_revision ON assessment(revision_id);
CREATE INDEX assessment_review_assessment ON assessment_review(assessment_id);
CREATE INDEX alert_version_assessment ON alert_version(assessment_id);
CREATE INDEX alert_predecessor ON alert(predecessor_id) WHERE predecessor_id IS NOT NULL;
CREATE INDEX alert_successor ON alert(successor_id) WHERE successor_id IS NOT NULL;
CREATE INDEX alert_reminder_notification ON alert_reminder(notification_id);
CREATE INDEX notification_recipient_notification ON notification_recipient(notification_id);
CREATE INDEX notification_created ON notification(created_at);
CREATE INDEX digest_source_revision ON digest_source(revision_id);
CREATE INDEX audit_event_time ON audit_event(happened_at);
CREATE INDEX sbom_revision_created ON sbom_revision(created_at);

-- The backup job writes a row before it copies the database, so every copy
-- carries the time at which it was taken.
CREATE TABLE backup_run (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    file text NOT NULL,
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    state text NOT NULL DEFAULT 'running' CHECK (state IN ('running','succeeded','failed','restored')),
    size bigint,
    digest text,
    CHECK ((state='running') = (finished_at IS NULL)),
    CHECK (state<>'succeeded' OR size IS NOT NULL AND digest IS NOT NULL)
);

-- Which database this is. A copy that was restored elsewhere finds other
-- values and holds its waiting deliveries before anything is sent.
CREATE FUNCTION present_database() RETURNS text LANGUAGE sql STABLE AS $$
    SELECT (SELECT system_identifier FROM pg_control_system())||'/'||(SELECT oid FROM pg_database WHERE datname=current_database())
$$;
CREATE TABLE installation (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    database text NOT NULL
);
INSERT INTO installation(database) VALUES (present_database());

CREATE TABLE recovery (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- The newest data that the copy contains, and when the service broke off.
    data_at timestamptz NOT NULL,
    stopped_at timestamptz,
    started_at timestamptz NOT NULL DEFAULT now(),
    -- What became of the deliveries that waited in the copy.
    resumed int NOT NULL DEFAULT 0,
    outdated int NOT NULL DEFAULT 0
);

-- A held delivery may have been sent after the copy was taken.
ALTER TABLE delivery DROP CONSTRAINT delivery_state_check;
ALTER TABLE delivery ADD CONSTRAINT delivery_state_check CHECK (state IN ('pending','sending','sent','failed','unknown','skipped','held'));
-- When a held delivery was due, or null when its attempt had begun.
ALTER TABLE delivery ADD COLUMN held_due timestamptz;
CREATE INDEX delivery_held ON delivery(id) WHERE state='held';
CREATE TABLE recovery_decision (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    delivery_id bigint NOT NULL REFERENCES delivery,
    decision text NOT NULL CHECK (decision IN ('resend','skip')),
    reason text NOT NULL,
    evidence text NOT NULL,
    decided_by bigint NOT NULL REFERENCES account,
    decided_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX recovery_decision_delivery ON recovery_decision(delivery_id);

-- Why a delivery should not leave any more. The settings and the alert may
-- have changed since it was planned.
CREATE FUNCTION delivery_obstacle(wanted bigint) RETURNS text LANGUAGE sql STABLE AS $$
    SELECT CASE
        WHEN d.channel='mail' AND s.mail IS NULL OR d.channel='slack' AND s.slack_credential_id IS NULL THEN 'channel_off'
        WHEN n.kind='alert' AND NOT EXISTS(SELECT FROM notification_alert x JOIN alert a ON a.id=x.alert_id WHERE x.notification_id=n.id AND a.closed_at IS NULL)
          OR n.kind='reminder' AND NOT EXISTS(SELECT FROM notification_alert x JOIN alert a ON a.id=x.alert_id WHERE x.notification_id=n.id AND a.state='open') THEN 'no_longer_needed'
        WHEN n.kind<>'test' AND NOT EXISTS(SELECT FROM audience_targets(n.audience_id,n.owners) t WHERE t.channel=d.channel AND t.target=d.target) THEN 'not_a_recipient'
    END FROM delivery d JOIN notification n ON n.id=d.notification_id CROSS JOIN notification_setting s WHERE d.id=wanted
$$;
ALTER TABLE notification DROP CONSTRAINT notification_kind_check;
ALTER TABLE notification ADD CONSTRAINT notification_kind_check CHECK (kind IN ('alert','reminder','daily','weekly','channel','source','test','watch','warning','backup','recovery'));

-- Removal of whole records. Each function returns how many it removed.
CREATE FUNCTION remove_notifications(old bigint[]) RETURNS bigint LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM recovery_decision WHERE delivery_id IN (SELECT id FROM delivery WHERE notification_id=ANY(old));
    DELETE FROM delivery_attempt WHERE delivery_id IN (SELECT id FROM delivery WHERE notification_id=ANY(old));
    DELETE FROM delivery WHERE notification_id=ANY(old);
    DELETE FROM alert_reminder WHERE notification_id=ANY(old);
    DELETE FROM notification_item WHERE notification_id=ANY(old);
    DELETE FROM notification_recipient WHERE notification_id=ANY(old);
    DELETE FROM notification_alert WHERE notification_id=ANY(old);
    DELETE FROM notification WHERE id=ANY(old);
    RETURN coalesce(cardinality(old),0);
END $$;
CREATE FUNCTION remove_alerts(old bigint[]) RETURNS bigint LANGUAGE plpgsql AS $$
BEGIN
    UPDATE alert SET predecessor_id=NULL WHERE predecessor_id=ANY(old);
    UPDATE alert SET successor_id=NULL WHERE successor_id=ANY(old);
    DELETE FROM notification_alert WHERE alert_id=ANY(old);
    DELETE FROM alert_reminder WHERE alert_id=ANY(old);
    DELETE FROM notice WHERE alert_id=ANY(old);
    DELETE FROM risk_request WHERE alert_id=ANY(old);
    DELETE FROM alert_activity WHERE alert_id=ANY(old);
    DELETE FROM alert_version WHERE alert_id=ANY(old);
    DELETE FROM alert WHERE id=ANY(old);
    RETURN coalesce(cardinality(old),0);
END $$;
CREATE FUNCTION remove_digests(old bigint[]) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE jobs bigint[] := ARRAY(SELECT job_id FROM public_digest WHERE id=ANY(old));
BEGIN
    DELETE FROM digest_source WHERE digest_id=ANY(old);
    DELETE FROM public_digest WHERE id=ANY(old);
    DELETE FROM job WHERE id=ANY(jobs) AND NOT EXISTS(SELECT FROM idempotency WHERE job_id=job.id);
    RETURN coalesce(cardinality(old),0);
END $$;
CREATE FUNCTION remove_articles(old bigint[]) RETURNS bigint LANGUAGE plpgsql AS $$
BEGIN
    UPDATE document SET revision_id=NULL WHERE id=ANY(old);
    DELETE FROM document_vulnerability WHERE document_id=ANY(old);
    DELETE FROM score_revision WHERE revision_id IN (SELECT id FROM document_revision WHERE document_id=ANY(old));
    DELETE FROM affected_package WHERE revision_id IN (SELECT id FROM document_revision WHERE document_id=ANY(old));
    DELETE FROM document_revision WHERE document_id=ANY(old);
    DELETE FROM document WHERE id=ANY(old);
    RETURN coalesce(cardinality(old),0);
END $$;
