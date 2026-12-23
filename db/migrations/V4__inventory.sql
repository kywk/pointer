-- One build of a service. Its name is the identifier that CI assigned.
CREATE TABLE build (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    service_id bigint NOT NULL REFERENCES service,
    name text NOT NULL,
    version text NOT NULL,
    image_digest text CHECK (image_digest ~ '^sha256:[0-9a-f]{64}$'),
    historical boolean NOT NULL DEFAULT false,
    row_version bigint NOT NULL DEFAULT 1,
    -- The newest complete import. A failed import never replaces it.
    revision_id bigint,
    -- The historical label alone does not prove that a build stopped running.
    retired_at timestamptz,
    retired_by bigint REFERENCES account,
    retirement_evidence text,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE(service_id, name),
    CHECK (num_nulls(retired_at, retired_by, retirement_evidence) IN (0, 3))
);
CREATE TABLE sbom_revision (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    build_id bigint NOT NULL REFERENCES build,
    number int NOT NULL,
    digest bytea NOT NULL,
    spec_version text NOT NULL CHECK (spec_version IN ('1.6','1.7')),
    serial text,
    raw bytea NOT NULL,
    created_by bigint NOT NULL REFERENCES account,
    created_at timestamptz NOT NULL DEFAULT now(),
    job_id bigint REFERENCES job,
    -- Set together with the components once the whole import succeeded.
    ready_at timestamptz,
    components int NOT NULL DEFAULT 0,
    coverage jsonb NOT NULL DEFAULT '[]',
    UNIQUE(build_id, number)
);
ALTER TABLE build ADD FOREIGN KEY (revision_id) REFERENCES sbom_revision;
CREATE INDEX build_revision ON build(revision_id);

CREATE TABLE component_occurrence (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    revision_id bigint NOT NULL REFERENCES sbom_revision,
    category text NOT NULL CHECK (category IN ('subject','base_image','os','runtime','direct','indirect','unlinked')),
    kind text NOT NULL,
    name text NOT NULL,
    version text NOT NULL DEFAULT '',
    purl text,
    -- The identity stays the same when the version changes.
    identity text NOT NULL,
    package_key text,
    product_key text,
    release text NOT NULL DEFAULT '',
    -- The version to compare. It can name the source package of an OS package.
    match_version text NOT NULL DEFAULT '',
    -- Shortest distance from the described application, unknown when unlinked.
    depth int
);
CREATE INDEX component_revision ON component_occurrence(revision_id, id);
CREATE INDEX component_package ON component_occurrence(package_key) WHERE package_key IS NOT NULL;
CREATE INDEX component_product ON component_occurrence(product_key) WHERE product_key IS NOT NULL;
CREATE INDEX component_name ON component_occurrence(lower(name)) WHERE package_key IS NULL AND product_key IS NULL;
CREATE TABLE dependency_edge (
    parent_id bigint NOT NULL REFERENCES component_occurrence,
    child_id bigint NOT NULL REFERENCES component_occurrence,
    PRIMARY KEY(child_id, parent_id)
);
CREATE INDEX dependency_parent ON dependency_edge(parent_id);
