-- Keep every original hit, even when a later comparison replaces the current
-- assessment. A missing historical judgement cannot be reconstructed safely.
ALTER TABLE alert_version ADD COLUMN hit_ids bigint[], ADD COLUMN last_seen timestamptz,
    ADD COLUMN in_period boolean NOT NULL DEFAULT true;
UPDATE alert_version v SET last_seen=d.observed_at
FROM alert a JOIN deployed_version d ON d.environment_id=a.environment_id
JOIN build b ON b.service_id=a.service_id AND b.name=d.build_name
WHERE v.alert_id=a.id AND v.build_id=b.id AND v.state='affected' AND a.closed_at IS NULL AND d.status='running';
UPDATE alert_version v SET hit_ids=(
    SELECT array_agg(a.id ORDER BY a.id) FROM assessment a
    WHERE a.revision_id=h.revision_id AND a.vulnerability_id=h.vulnerability_id
      AND a.verdict='confirmed' AND a.superseded_at IS NULL)
FROM assessment h JOIN alert x ON x.vulnerability_id=h.vulnerability_id
WHERE x.id=v.alert_id AND x.environment_id IS NOT NULL AND x.closed_at IS NULL
  AND h.id=v.assessment_id AND h.superseded_at IS NULL AND h.verdict='confirmed';

CREATE TABLE alert_remediation (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_id bigint NOT NULL REFERENCES alert,
    service_id bigint NOT NULL REFERENCES service,
    environment_id bigint NOT NULL REFERENCES environment,
    vulnerability_id bigint NOT NULL REFERENCES vulnerability,
    source text NOT NULL,
    effective_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    observed_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL,
    report_id bigint NOT NULL REFERENCES deployment_report,
    invalidated_at timestamptz,
    invalid_reason text,
    CHECK (effective_at <= observed_at),
    CHECK ((invalidated_at IS NULL) = (invalid_reason IS NULL))
);
CREATE UNIQUE INDEX alert_remediation_active ON alert_remediation(alert_id) WHERE invalidated_at IS NULL;
CREATE INDEX alert_remediation_history ON alert_remediation(alert_id,effective_at,id);

-- Snapshot values survive inventory retention and subsequent revisions.
CREATE TABLE alert_remediation_detail (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    remediation_id bigint NOT NULL REFERENCES alert_remediation,
    side text NOT NULL CHECK (side IN ('before','after')),
    build_id bigint NOT NULL,
    build_name text NOT NULL,
    version text NOT NULL,
    commit_sha text NOT NULL,
    revision_id bigint NOT NULL,
    purl text NOT NULL,
    component_version text NOT NULL,
    reason text NOT NULL,
    assessment_id bigint NOT NULL,
    artifact_type text NOT NULL,
    artifact_digest text NOT NULL
);
CREATE INDEX alert_remediation_details ON alert_remediation_detail(remediation_id,id);
