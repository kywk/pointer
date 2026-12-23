-- Digests that an AI writes from public documents. Nothing here refers to a
-- service, an inventory, a deployment or an alert, and nothing there reads it.
CREATE TABLE ai_setting (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    version bigint NOT NULL DEFAULT 1,
    mode text NOT NULL DEFAULT 'off' CHECK (mode IN ('off','openai','corgi')),
    -- The base address of the API, or of the gateway without its version.
    endpoint text NOT NULL DEFAULT '',
    model text NOT NULL DEFAULT '',
    project text NOT NULL DEFAULT '',
    agent text NOT NULL DEFAULT '',
    credential_id bigint REFERENCES integration_credential,
    daily_limit int NOT NULL DEFAULT 200 CHECK (daily_limit BETWEEN 1 AND 5000),
    -- Earlier failures do not count against the new settings.
    changed_at timestamptz NOT NULL DEFAULT now(),
    CHECK (mode='off' OR endpoint<>''),
    CHECK (mode<>'openai' OR model<>''),
    CHECK (mode<>'corgi' OR project<>'' AND agent<>'' AND credential_id IS NOT NULL)
);
INSERT INTO ai_setting DEFAULT VALUES;

ALTER TABLE job DROP CONSTRAINT job_kind_check;
ALTER TABLE job ADD CONSTRAINT job_kind_check CHECK (kind IN ('source.sync','sbom.import','match','ai.digest'));

-- One attempt to write about one subject. A new attempt is a new row, and the
-- latest finished row is shown. The job holds state and failure.
CREATE TABLE public_digest (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    job_id bigint NOT NULL UNIQUE REFERENCES job,
    kind text NOT NULL CHECK (kind IN ('article','vulnerability','daily','test')),
    document_id bigint REFERENCES document,
    vulnerability_id bigint REFERENCES vulnerability,
    -- The local date on which the period of a daily digest ends.
    day date,
    -- Digest of the texts, and the newest revision compared with them.
    basis bytea NOT NULL,
    seen bigint NOT NULL DEFAULT 0,
    -- A repeated request carries the same message, so an agent works once.
    message_id uuid NOT NULL DEFAULT gen_random_uuid(),
    task_id text,
    mode text,
    generator text,
    title text,
    summary text,
    threat text,
    technologies text[] NOT NULL DEFAULT '{}',
    -- Title, text and source numbers. Advice, or the topics of a day.
    points jsonb NOT NULL DEFAULT '[]',
    created_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    CHECK ((kind='article') = (document_id IS NOT NULL)),
    CHECK ((kind='vulnerability') = (vulnerability_id IS NOT NULL)),
    CHECK ((kind='daily') = (day IS NOT NULL)),
    CHECK (finished_at IS NULL OR mode IS NOT NULL AND generator IS NOT NULL AND title IS NOT NULL AND summary IS NOT NULL)
);
CREATE INDEX public_digest_document ON public_digest(document_id, id) WHERE document_id IS NOT NULL;
CREATE INDEX public_digest_vulnerability ON public_digest(vulnerability_id, id) WHERE vulnerability_id IS NOT NULL;
CREATE INDEX public_digest_day ON public_digest(day, id) WHERE day IS NOT NULL;
CREATE INDEX public_digest_created ON public_digest(created_at);
-- The exact revisions that were sent, numbered as the text cites them.
CREATE TABLE digest_source (
    digest_id bigint REFERENCES public_digest,
    number int CHECK (number>0),
    revision_id bigint NOT NULL REFERENCES document_revision,
    cited boolean NOT NULL DEFAULT false,
    PRIMARY KEY(digest_id, number)
);
CREATE VIEW digest AS
    SELECT p.*, j.error_code AS error, j.attempts,
           CASE WHEN p.finished_at IS NOT NULL THEN 'done' WHEN j.state IN ('queued','running') THEN 'waiting' ELSE 'failed' END AS state
    FROM public_digest p JOIN job j ON j.id=p.job_id;

-- The versions from which an advisory states that a package is repaired.
CREATE FUNCTION fixed_versions(otherwise text, spans jsonb) RETURNS text[] LANGUAGE sql IMMUTABLE AS $$
    SELECT ARRAY(SELECT DISTINCT fix FROM (
        SELECT CASE WHEN x->>'status'='affected' THEN x->>'before' WHEN otherwise='affected' AND x->>'status'='unaffected' THEN nullif(x->>'from','0') END AS fix
        FROM jsonb_array_elements(spans) x) f
        WHERE fix IS NOT NULL AND NOT EXISTS(SELECT FROM jsonb_array_elements(spans) y WHERE y->>'status'='affected' AND fix IN (y->>'from', y->>'exact')) ORDER BY 1)
$$;
