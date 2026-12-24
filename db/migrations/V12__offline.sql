-- Keys that may sign bundles of public intelligence. A security administrator
-- decides about them, as with the trust in a source.
CREATE TABLE bundle_signer (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL,
    fingerprint text NOT NULL,
    public_key text NOT NULL,
    added_by bigint NOT NULL REFERENCES account,
    added_at timestamptz NOT NULL DEFAULT now(),
    revoked_by bigint REFERENCES account,
    revoked_at timestamptz,
    CHECK ((revoked_by IS NULL) = (revoked_at IS NULL))
);
CREATE UNIQUE INDEX bundle_signer_active ON bundle_signer(fingerprint) WHERE revoked_at IS NULL;

ALTER TABLE job DROP CONSTRAINT job_kind_check;
ALTER TABLE job ADD CONSTRAINT job_kind_check CHECK (kind IN ('source.sync','sbom.import','match','ai.digest','bundle.import'));

-- One uploaded bundle. The job holds state and failure.
CREATE TABLE bundle_import (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    job_id bigint NOT NULL UNIQUE REFERENCES job,
    name text NOT NULL,
    size bigint NOT NULL,
    created_by bigint NOT NULL REFERENCES account,
    created_at timestamptz NOT NULL DEFAULT now(),
    -- Known only after a trusted signature was found.
    signer_id bigint REFERENCES bundle_signer,
    manifest jsonb,
    digest bytea,
    -- What a refused bundle would have needed.
    detail jsonb NOT NULL DEFAULT '{}',
    result jsonb,
    applied_at timestamptz,
    -- The earlier import of the same bundle.
    repeats bigint REFERENCES bundle_import,
    CHECK (applied_at IS NULL OR manifest IS NOT NULL AND digest IS NOT NULL AND repeats IS NULL)
);
CREATE UNIQUE INDEX bundle_import_applied ON bundle_import((manifest->>'id')) WHERE applied_at IS NOT NULL;
-- The file itself, until its job has ended. API and worker may run apart.
CREATE TABLE bundle_part (
    import_id bigint REFERENCES bundle_import,
    number int,
    data bytea NOT NULL,
    PRIMARY KEY(import_id, number)
);
ALTER TABLE bundle_part ALTER COLUMN data SET STORAGE EXTERNAL;

-- A source that is not enabled can still be fed by bundles. The first time says
-- when its data arrived here, the second when the connected host read it.
ALTER TABLE source ADD COLUMN imported_at timestamptz, ADD COLUMN collected_at timestamptz;
