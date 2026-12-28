-- V23__source_coordinates_and_ci_ingest.sql

-- 1. Service-scoped CI/CD SBOM ingest tokens (plaintext never stored).
CREATE TABLE ingest_token (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    service_id bigint NOT NULL REFERENCES service,
    name text NOT NULL,
    token_prefix text NOT NULL,
    secret_hash bytea NOT NULL,
    scopes text[] NOT NULL DEFAULT ARRAY['sbom:ingest']
        CHECK (scopes <@ ARRAY['sbom:ingest'] AND cardinality(scopes) > 0),
    created_by bigint NOT NULL REFERENCES account,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    revoked_at timestamptz,
    revoked_by bigint REFERENCES account,
    last_used_at timestamptz,
    version bigint NOT NULL DEFAULT 1,
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);
CREATE UNIQUE INDEX ingest_token_active_name ON ingest_token(service_id, lower(name)) WHERE revoked_at IS NULL;
CREATE INDEX ingest_token_service ON ingest_token(service_id, id DESC);

-- 2. Source coordinates & ingest provenance on build.
ALTER TABLE build
    ADD COLUMN repo_url text CHECK (repo_url IS NULL OR length(repo_url) BETWEEN 1 AND 500),
    ADD COLUMN commit_sha text CHECK (commit_sha IS NULL OR commit_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    ADD COLUMN branch text CHECK (branch IS NULL OR length(branch) BETWEEN 1 AND 255),
    ADD COLUMN source_provider text CHECK (source_provider IS NULL OR source_provider IN ('github','gitlab','gitea','bitbucket','azure_devops','other')),
    ADD COLUMN ingest_source text NOT NULL DEFAULT 'manual' CHECK (ingest_source IN ('manual','husky','ci'));

CREATE INDEX build_source_commit ON build(service_id, commit_sha) WHERE commit_sha IS NOT NULL;

-- 3. Allow sbom_revision to be authored by an ingest_token instead of a human account.
ALTER TABLE sbom_revision ALTER COLUMN created_by DROP NOT NULL;
ALTER TABLE sbom_revision ADD COLUMN ingest_token_id bigint REFERENCES ingest_token;
ALTER TABLE sbom_revision ADD CONSTRAINT sbom_revision_actor_check
    CHECK ((created_by IS NOT NULL) <> (ingest_token_id IS NOT NULL));
