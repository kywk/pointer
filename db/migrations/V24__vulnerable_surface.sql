ALTER TABLE job DROP CONSTRAINT job_kind_check;
ALTER TABLE job ADD CONSTRAINT job_kind_check
    CHECK (kind IN ('source.sync','source.reparse','sbom.import','match','ai.digest','ai.surface','bundle.import','retention.clean'));

-- Structured affected functional surfaces extracted strictly from public advisories/articles.
-- Revisions are append-only per (vulnerability_id, package_key) so stage-2 assessments
-- retain an immutable reference to the surface revision they were evaluated against.
CREATE TABLE vulnerable_surface (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    vulnerability_id bigint NOT NULL REFERENCES vulnerability,
    package_key text NOT NULL DEFAULT '',
    revision int NOT NULL CHECK (revision >= 1),
    status text NOT NULL CHECK (status IN ('ready','insufficient')),
    summary text NOT NULL DEFAULT '',
    affected_modules text[] NOT NULL DEFAULT '{}',
    affected_symbols text[] NOT NULL DEFAULT '{}',
    required_conditions text NOT NULL DEFAULT '',
    citations jsonb NOT NULL DEFAULT '[]',
    provider text NOT NULL CHECK (provider IN ('openai','corgi')),
    generator text NOT NULL DEFAULT '',
    confidence numeric(3,2) CHECK (confidence IS NULL OR confidence BETWEEN 0 AND 1),
    basis bytea NOT NULL,
    seen bigint NOT NULL DEFAULT 0,
    generated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE(vulnerability_id, package_key, revision)
);
CREATE INDEX vulnerable_surface_lookup ON vulnerable_surface(vulnerability_id, package_key, revision DESC);

-- Tracks ai.surface extraction jobs (parallel to public_digest).
CREATE TABLE surface_extraction (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    job_id bigint NOT NULL UNIQUE REFERENCES job,
    vulnerability_id bigint NOT NULL REFERENCES vulnerability,
    basis bytea NOT NULL,
    seen bigint NOT NULL DEFAULT 0,
    message_id uuid NOT NULL DEFAULT gen_random_uuid(),
    task_id text,
    created_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz
);
CREATE INDEX surface_extraction_vuln ON surface_extraction(vulnerability_id, id DESC);
CREATE INDEX surface_extraction_created ON surface_extraction(created_at);

CREATE TABLE surface_source (
    extraction_id bigint NOT NULL REFERENCES surface_extraction ON DELETE CASCADE,
    number int NOT NULL CHECK (number > 0),
    revision_id bigint NOT NULL REFERENCES document_revision,
    cited boolean NOT NULL DEFAULT false,
    PRIMARY KEY(extraction_id, number)
);
CREATE INDEX surface_source_revision ON surface_source(revision_id);

CREATE FUNCTION remove_surface_extractions(old bigint[]) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE jobs bigint[] := ARRAY(SELECT job_id FROM surface_extraction WHERE id=ANY(old));
BEGIN
    DELETE FROM surface_source WHERE extraction_id=ANY(old);
    DELETE FROM surface_extraction WHERE id=ANY(old);
    DELETE FROM job WHERE id=ANY(jobs) AND NOT EXISTS(SELECT FROM idempotency WHERE job_id=job.id);
    RETURN coalesce(cardinality(old),0);
END $$;
