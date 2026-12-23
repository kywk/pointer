-- Set once every advisory was compared with this inventory. Before that, a
-- missing judgement says nothing.
ALTER TABLE sbom_revision ADD COLUMN matched_at timestamptz;

-- One confirmed risk that people follow until it is proven gone. It concerns
-- either a production environment or one build that is not in production.
CREATE TABLE alert (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    service_id bigint NOT NULL REFERENCES service,
    vulnerability_id bigint NOT NULL REFERENCES vulnerability,
    environment_id bigint REFERENCES environment,
    build_id bigint REFERENCES build,
    state text NOT NULL DEFAULT 'open'
        CHECK (state IN ('open','acknowledged','working','fixed','accepted','review','closed','excluded','promoted')),
    -- What the evidence says now, apart from what people have done about it.
    standing text NOT NULL DEFAULT 'affected' CHECK (standing IN ('affected','disputed','cleared')),
    urgency text NOT NULL CHECK (urgency IN ('immediate','daily','watch')),
    score numeric(3,1),
    kev boolean NOT NULL,
    -- Component classes of the hits. An inventory without them proves nothing.
    categories text[] NOT NULL,
    assignee_id bigint REFERENCES account,
    version bigint NOT NULL DEFAULT 1,
    opened_at timestamptz NOT NULL DEFAULT now(),
    -- Since when nobody has taken over. Reminders count from here.
    waiting_since timestamptz DEFAULT now(),
    accepted_until timestamptz,
    closed_at timestamptz,
    -- The earlier case that a new hit follows, and the production alert that
    -- took over a build warning.
    predecessor_id bigint REFERENCES alert,
    successor_id bigint REFERENCES alert,
    CHECK (num_nonnulls(environment_id, build_id)=1),
    CHECK ((state IN ('closed','excluded','promoted')) = (closed_at IS NOT NULL)),
    CHECK ((state='open') = (waiting_since IS NOT NULL)),
    CHECK ((state='accepted') = (accepted_until IS NOT NULL))
);
CREATE UNIQUE INDEX alert_production ON alert(environment_id, vulnerability_id) WHERE environment_id IS NOT NULL AND closed_at IS NULL;
CREATE UNIQUE INDEX alert_build ON alert(build_id, vulnerability_id) WHERE build_id IS NOT NULL AND closed_at IS NULL;
CREATE INDEX alert_scope ON alert(service_id, vulnerability_id);
CREATE INDEX alert_vulnerability ON alert(vulnerability_id);
CREATE INDEX alert_expiry ON alert(accepted_until) WHERE state='accepted';

-- Every build that the alert ever covered, with what the evidence says now.
CREATE TABLE alert_version (
    alert_id bigint NOT NULL REFERENCES alert,
    build_id bigint NOT NULL REFERENCES build,
    state text NOT NULL CHECK (state IN ('affected','exited','excluded')),
    assessment_id bigint REFERENCES assessment,
    changed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(alert_id, build_id)
);
CREATE INDEX alert_version_build ON alert_version(build_id);

CREATE TABLE alert_activity (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_id bigint NOT NULL REFERENCES alert,
    action text NOT NULL,
    from_state text,
    to_state text,
    -- Without an account, new evidence or an expired term caused the change.
    account_id bigint REFERENCES account,
    note text,
    detail jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX alert_activity_alert ON alert_activity(alert_id, id);

CREATE TABLE risk_request (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_id bigint NOT NULL REFERENCES alert,
    builds bigint[] NOT NULL CHECK (cardinality(builds)>0),
    rationale text NOT NULL,
    expires_at timestamptz NOT NULL,
    requested_by bigint NOT NULL REFERENCES account,
    requested_at timestamptz NOT NULL DEFAULT now(),
    decision text CHECK (decision IN ('approved','rejected','withdrawn')),
    decided_by bigint REFERENCES account,
    decided_at timestamptz,
    reason text,
    CHECK (decided_by<>requested_by),
    CHECK ((decision IS NULL) = (decided_at IS NULL)),
    CHECK (coalesce(decision IN ('approved','rejected'),false) = (decided_by IS NOT NULL AND reason IS NOT NULL))
);
CREATE UNIQUE INDEX risk_request_pending ON risk_request(alert_id) WHERE decision IS NULL;
CREATE INDEX risk_request_alert ON risk_request(alert_id, id);

-- News about an alert that people must receive. It is written together with the
-- change, so neither can exist without the other.
CREATE TABLE notice (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_id bigint NOT NULL REFERENCES alert,
    event text NOT NULL CHECK (event IN ('opened','raised','scope_changed','expired')),
    urgency text NOT NULL CHECK (urgency IN ('immediate','daily','watch')),
    score numeric(3,1),
    kev boolean NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX notice_alert ON notice(alert_id);

-- Inventories that were judged before alerts existed are compared once more.
INSERT INTO job(kind, service_id, payload)
SELECT 'match', service_id, jsonb_build_object('revision', revision_id) FROM build WHERE revision_id IS NOT NULL;
