-- One place where a service runs. The state and versions below follow from the
-- reports and are derived again whenever a report arrives.
CREATE TABLE environment (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    service_id bigint NOT NULL REFERENCES service,
    name text NOT NULL,
    production boolean NOT NULL,
    state text NOT NULL DEFAULT 'partial' CHECK (state IN ('partial','confirmed','unconfirmed')),
    -- When the newest complete listing was observed.
    complete_at timestamptz,
    conflicts jsonb NOT NULL DEFAULT '[]',
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX environment_name ON environment(service_id, lower(name));

-- Deployment evidence as it was reported. Rows are never changed.
CREATE TABLE deployment_report (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    environment_id bigint NOT NULL REFERENCES environment,
    source text NOT NULL CHECK (source IN ('cd','manual')),
    kind text NOT NULL CHECK (kind IN ('event','snapshot')),
    external_id text NOT NULL,
    action text CHECK (action IN ('deploy','rollback','remove')),
    complete boolean NOT NULL DEFAULT false,
    digest bytea NOT NULL,
    observed_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    credential_id bigint REFERENCES integration_credential,
    account_id bigint REFERENCES account,
    evidence text,
    UNIQUE(environment_id, source, kind, external_id),
    CHECK ((kind='event') = (action IS NOT NULL)),
    CHECK (kind='snapshot' OR NOT complete),
    CHECK ((source='cd') = (credential_id IS NOT NULL)),
    CHECK ((source='manual') = (account_id IS NOT NULL)),
    CHECK ((source='manual') = (evidence IS NOT NULL))
);
CREATE INDEX deployment_report_time ON deployment_report(environment_id, observed_at);
CREATE TABLE deployment_member (
    report_id bigint NOT NULL REFERENCES deployment_report,
    build_name text NOT NULL,
    image_digest text CHECK (image_digest ~ '^sha256:[0-9a-f]{64}$'),
    -- An event does not say how many instances changed.
    instances int CHECK (instances>=0),
    PRIMARY KEY(report_id, build_name)
);

-- Versions that may still run. A reported removal alone proves no full exit.
CREATE TABLE deployed_version (
    environment_id bigint NOT NULL REFERENCES environment,
    build_name text NOT NULL,
    image_digest text,
    instances int,
    status text NOT NULL CHECK (status IN ('running','removal_reported')),
    observed_at timestamptz NOT NULL,
    report_id bigint NOT NULL REFERENCES deployment_report,
    PRIMARY KEY(environment_id, build_name)
);
