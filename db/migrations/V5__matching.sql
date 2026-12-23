-- One judgement about a component of an inventory. Rows are never rewritten.
-- A changed judgement supersedes the former one, so both stay traceable.
CREATE TABLE assessment (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    revision_id bigint NOT NULL REFERENCES sbom_revision,
    -- Without a component, the whole class named by the category is missing.
    component_id bigint REFERENCES component_occurrence,
    category text NOT NULL,
    vulnerability_id bigint REFERENCES vulnerability,
    verdict text NOT NULL CHECK (verdict IN ('confirmed','suspected','not_affected','undetermined')),
    reason text NOT NULL,
    disputed boolean NOT NULL DEFAULT false,
    urgency text NOT NULL DEFAULT 'none' CHECK (urgency IN ('immediate','daily','watch','none')),
    score numeric(3,1),
    kev boolean NOT NULL DEFAULT false,
    -- References to the document revisions, ranges, score and review used.
    evidence jsonb NOT NULL DEFAULT '[]',
    digest bytea NOT NULL,
    -- What a review confirmed. It changes only when applicability changes.
    basis bytea NOT NULL,
    rule_version int NOT NULL,
    job_id bigint REFERENCES job,
    created_at timestamptz NOT NULL DEFAULT now(),
    superseded_at timestamptz,
    closed_reason text,
    CHECK (vulnerability_id IS NOT NULL OR verdict='undetermined'),
    CHECK (urgency='none' OR verdict='confirmed')
);
CREATE UNIQUE INDEX assessment_current ON assessment(revision_id, coalesce(component_id,0), coalesce(vulnerability_id,0), category)
    WHERE superseded_at IS NULL;
CREATE INDEX assessment_vulnerability ON assessment(vulnerability_id) WHERE superseded_at IS NULL;
CREATE INDEX assessment_component ON assessment(component_id, vulnerability_id, id);

-- A review covers one version of a component in one service, in every build.
CREATE TABLE assessment_review (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    assessment_id bigint NOT NULL REFERENCES assessment,
    service_id bigint NOT NULL REFERENCES service,
    identity text NOT NULL,
    vulnerability_id bigint NOT NULL REFERENCES vulnerability,
    basis bytea NOT NULL,
    conclusion text NOT NULL CHECK (conclusion IN ('confirmed','not_affected')),
    rationale text NOT NULL,
    reviewed_by bigint NOT NULL REFERENCES account,
    reviewed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX assessment_review_scope ON assessment_review(vulnerability_id, service_id, identity, id);
