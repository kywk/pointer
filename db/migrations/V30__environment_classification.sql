-- Existing classifications inherit the server default until explicitly set.
ALTER TABLE environment
    ADD COLUMN production_override boolean,
    ADD COLUMN classification_version bigint NOT NULL DEFAULT 1 CHECK (classification_version > 0),
    ADD CONSTRAINT environment_override_matches CHECK (production_override IS NULL OR production = production_override);
