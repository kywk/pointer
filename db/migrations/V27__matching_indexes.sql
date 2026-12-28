-- V27: Performance indexes for vulnerability merge lookups, SBOM import job
-- lookups, and revision-scoped matching joins.
CREATE INDEX IF NOT EXISTS vulnerability_merged_into
    ON vulnerability (merged_into)
    WHERE merged_into IS NOT NULL;

CREATE INDEX IF NOT EXISTS sbom_revision_job
    ON sbom_revision (job_id)
    WHERE job_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS component_occurrence_rev_pkg
    ON component_occurrence (revision_id, package_key)
    WHERE package_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS component_occurrence_rev_prod
    ON component_occurrence (revision_id, product_key)
    WHERE product_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS affected_package_rev_pkg
    ON affected_package (revision_id, package_key);
