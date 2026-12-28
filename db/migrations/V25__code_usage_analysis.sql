-- V25__code_usage_analysis.sql

-- 1. Allow controlled analysis agent credentials in integration_credential.
ALTER TABLE integration_credential DROP CONSTRAINT integration_credential_kind_check;
ALTER TABLE integration_credential ADD CONSTRAINT integration_credential_kind_check
    CHECK (kind IN ('cd','smtp','slack','ai','agent'));

-- 2. Singleton configuration for the Controlled Analysis Agent (strictly separate from ai_setting).
CREATE TABLE reachability_setting (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    version bigint NOT NULL DEFAULT 1,
    mode text NOT NULL DEFAULT 'off' CHECK (mode IN ('off','webhook','corgi')),
    endpoint text NOT NULL DEFAULT '',
    project text NOT NULL DEFAULT '',
    agent text NOT NULL DEFAULT '',
    credential_id bigint REFERENCES integration_credential,
    callback_credential_id bigint REFERENCES integration_credential,
    timeout_seconds int NOT NULL DEFAULT 900 CHECK (timeout_seconds BETWEEN 30 AND 7200),
    changed_at timestamptz NOT NULL DEFAULT now(),
    CHECK (mode='off' OR (endpoint<>'' AND callback_credential_id IS NOT NULL)),
    CHECK (mode<>'corgi' OR (project<>'' AND agent<>'' AND credential_id IS NOT NULL))
);
INSERT INTO reachability_setting DEFAULT VALUES;

-- 3. Stage-2 per-assessment code usage analysis & human confirmation audit.
CREATE TABLE code_usage_assessment (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    assessment_id bigint NOT NULL REFERENCES assessment ON DELETE CASCADE,
    build_id bigint NOT NULL REFERENCES build ON DELETE CASCADE,
    vulnerability_id bigint NOT NULL REFERENCES vulnerability,
    package_key text NOT NULL DEFAULT '',
    purl text NOT NULL DEFAULT '',
    surface_id bigint REFERENCES vulnerable_surface ON DELETE SET NULL,
    surface_revision int NOT NULL DEFAULT 0,
    verdict text NOT NULL CHECK (verdict IN ('used','possibly_used','not_used','undetermined','pending')),
    confidence numeric(3,2) CHECK (confidence IS NULL OR confidence BETWEEN 0 AND 1),
    evidence_chain jsonb NOT NULL DEFAULT '[]',
    search_scope text NOT NULL DEFAULT '',
    failure_reason text NOT NULL DEFAULT '',
    cache_key bytea,
    source_hash text NOT NULL DEFAULT '',
    cached_from_id bigint REFERENCES code_usage_assessment ON DELETE SET NULL,
    trigger_kind text NOT NULL DEFAULT 'auto' CHECK (trigger_kind IN ('auto','manual')),
    triggered_by bigint REFERENCES account,
    reviewed_by bigint REFERENCES account,
    reviewed_at timestamptz,
    review_conclusion text CHECK (review_conclusion IS NULL OR review_conclusion IN ('not_used','used')),
    review_action text CHECK (review_action IS NULL OR review_action IN ('exclude','downgrade')),
    review_note text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    superseded_at timestamptz,
    CHECK ((reviewed_by IS NULL) = (reviewed_at IS NULL) AND (reviewed_at IS NULL) = (review_conclusion IS NULL)),
    CHECK (review_action IS NULL OR review_conclusion='not_used')
);
CREATE UNIQUE INDEX code_usage_current ON code_usage_assessment(assessment_id) WHERE superseded_at IS NULL;
CREATE INDEX code_usage_cache ON code_usage_assessment(cache_key, id DESC)
    WHERE cache_key IS NOT NULL AND superseded_at IS NULL AND verdict IN ('used','possibly_used','not_used');
CREATE INDEX code_usage_build_vuln ON code_usage_assessment(build_id, vulnerability_id) WHERE superseded_at IS NULL;

-- 4. PostgreSQL queue for asynchronous controlled analysis agent jobs.
CREATE TABLE analysis_job (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code_usage_id bigint NOT NULL REFERENCES code_usage_assessment ON DELETE CASCADE,
    status text NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued','dispatched','running','succeeded','failed','timed_out','cancelled')),
    message_id uuid NOT NULL DEFAULT gen_random_uuid(),
    external_task_id text,
    callback_digest bytea,
    attempts int NOT NULL DEFAULT 0,
    next_run_at timestamptz NOT NULL DEFAULT now(),
    timeout_at timestamptz,
    last_error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz
);
CREATE INDEX analysis_job_due ON analysis_job(next_run_at, id) WHERE status='queued';
CREATE INDEX analysis_job_timeout ON analysis_job(timeout_at) WHERE status IN ('dispatched','running') AND timeout_at IS NOT NULL;
CREATE INDEX analysis_job_usage ON analysis_job(code_usage_id, id DESC);
