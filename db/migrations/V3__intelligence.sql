CREATE TABLE source (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL UNIQUE,
    kind text NOT NULL CHECK (kind IN ('cve','nvd','kev','osv','feed')),
    url text NOT NULL,
    redirect_hosts text[] NOT NULL DEFAULT '{}',
    trust text NOT NULL DEFAULT 'C' CHECK (trust IN ('A','B','C')),
    enabled boolean NOT NULL DEFAULT false,
    interval_minutes int NOT NULL CHECK (interval_minutes BETWEEN 5 AND 10080),
    version bigint NOT NULL DEFAULT 1,
    -- The position moves in the same transaction as the documents it covers.
    position jsonb NOT NULL DEFAULT '{}',
    active_since timestamptz,
    next_run timestamptz NOT NULL DEFAULT now(),
    last_attempt timestamptz,
    last_success timestamptz,
    covered_from timestamptz,
    covered_to timestamptz,
    failures int NOT NULL DEFAULT 0
);
CREATE TABLE trust_review (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_id bigint NOT NULL REFERENCES source,
    level text NOT NULL CHECK (level IN ('A','B','C')),
    reason text NOT NULL,
    requested_by bigint NOT NULL REFERENCES account,
    requested_at timestamptz NOT NULL DEFAULT now(),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','approved','rejected')),
    note text,
    decided_by bigint REFERENCES account,
    decided_at timestamptz,
    CHECK ((state='pending') = (decided_by IS NULL))
);
CREATE UNIQUE INDEX trust_review_pending ON trust_review(source_id) WHERE state='pending';

CREATE TABLE job (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('source.sync','sbom.import','match')),
    source_id bigint REFERENCES source,
    service_id bigint REFERENCES service,
    payload jsonb NOT NULL DEFAULT '{}',
    state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','running','succeeded','partial','failed')),
    run_at timestamptz NOT NULL DEFAULT now(),
    lease uuid,
    lease_until timestamptz,
    attempts int NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    finished_at timestamptz,
    result jsonb,
    error_code text
);
CREATE INDEX job_due ON job(kind, run_at) WHERE state IN ('queued','running');
CREATE UNIQUE INDEX job_source_active ON job(source_id) WHERE kind='source.sync' AND state IN ('queued','running');
CREATE TABLE idempotency (
    actor text NOT NULL,
    operation text NOT NULL,
    target text NOT NULL,
    key text NOT NULL,
    digest bytea NOT NULL,
    job_id bigint REFERENCES job,
    answer jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(actor, operation, target, key)
);

CREATE TABLE fetch_run (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_id bigint NOT NULL REFERENCES source,
    job_id bigint NOT NULL REFERENCES job,
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    state text NOT NULL DEFAULT 'running' CHECK (state IN ('running','succeeded','partial','failed')),
    added int NOT NULL DEFAULT 0,
    revised int NOT NULL DEFAULT 0,
    unchanged int NOT NULL DEFAULT 0,
    rejected int NOT NULL DEFAULT 0,
    rejected_ids text[] NOT NULL DEFAULT '{}',
    error_code text
);
CREATE INDEX fetch_run_source ON fetch_run(source_id, id);

-- A CVE number is the preferred key. Other identifiers become aliases only
-- when a source states that they name the same vulnerability.
CREATE TABLE vulnerability (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    key text NOT NULL UNIQUE,
    version bigint NOT NULL DEFAULT 1,
    merged_into bigint REFERENCES vulnerability
);
CREATE TABLE vulnerability_alias (
    alias text PRIMARY KEY,
    vulnerability_id bigint NOT NULL REFERENCES vulnerability
);
CREATE INDEX vulnerability_alias_target ON vulnerability_alias(vulnerability_id);

CREATE TABLE document (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_id bigint NOT NULL REFERENCES source,
    external_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('vulnerability','kev','article')),
    revision_id bigint,
    search tsvector,
    UNIQUE(source_id, external_id)
);
CREATE INDEX document_search ON document USING gin(search);
CREATE TABLE document_revision (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    document_id bigint NOT NULL REFERENCES document,
    job_id bigint REFERENCES job,
    digest bytea NOT NULL,
    title text NOT NULL,
    body text NOT NULL,
    url text NOT NULL,
    published_at timestamptz,
    modified_at timestamptz,
    fetched_at timestamptz NOT NULL DEFAULT now(),
    withdrawn boolean NOT NULL DEFAULT false,
    -- Original advisories this document cites. Relays of one advisory share it.
    origins text[] NOT NULL DEFAULT '{}',
    raw bytea NOT NULL
);
CREATE INDEX document_revision_document ON document_revision(document_id, id);
ALTER TABLE document ADD FOREIGN KEY (revision_id) REFERENCES document_revision;
CREATE TABLE document_vulnerability (
    document_id bigint REFERENCES document,
    vulnerability_id bigint REFERENCES vulnerability,
    PRIMARY KEY(document_id, vulnerability_id)
);
CREATE INDEX document_vulnerability_target ON document_vulnerability(vulnerability_id);

CREATE TABLE affected_package (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    revision_id bigint NOT NULL REFERENCES document_revision,
    package_key text NOT NULL,
    name text NOT NULL,
    release text NOT NULL DEFAULT '',
    otherwise text NOT NULL CHECK (otherwise IN ('affected','unaffected','unknown')),
    conditional boolean NOT NULL DEFAULT false,
    spans jsonb NOT NULL
);
CREATE INDEX affected_package_revision ON affected_package(revision_id);
CREATE INDEX affected_package_key ON affected_package(package_key);
CREATE INDEX affected_package_name ON affected_package(name);
CREATE TABLE score_revision (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    revision_id bigint NOT NULL REFERENCES document_revision,
    package_key text,
    origin text NOT NULL,
    cvss text NOT NULL,
    vector text NOT NULL,
    base numeric(3,1) NOT NULL CHECK (base BETWEEN 0 AND 10)
);
CREATE INDEX score_revision_revision ON score_revision(revision_id);

-- Enabling a source is the administrator's decision to connect. Redirects may
-- only reach the source host or the hosts listed here.
INSERT INTO source(name,kind,url,trust,interval_minutes) VALUES
 ('CVE List','cve','https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json','A',15),
 ('NVD','nvd','https://services.nvd.nist.gov/rest/json/cves/2.0','A',120),
 ('CISA KEV','kev','https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json','A',30),
 ('OSV Maven','osv','https://osv-vulnerabilities.storage.googleapis.com/Maven/','B',120),
 ('OSV npm','osv','https://osv-vulnerabilities.storage.googleapis.com/npm/','B',120),
 ('OSV PyPI','osv','https://osv-vulnerabilities.storage.googleapis.com/PyPI/','B',120),
 ('OSV Go','osv','https://osv-vulnerabilities.storage.googleapis.com/Go/','B',120),
 ('OSV Debian','osv','https://osv-vulnerabilities.storage.googleapis.com/Debian/','B',120),
 ('OSV Alpine','osv','https://osv-vulnerabilities.storage.googleapis.com/Alpine/','B',120),
 ('Spring 安全公告','feed','https://spring.io/security.atom','A',60),
 ('Oracle 安全公告','feed','https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml','A',60),
 ('Node.js 安全公告','feed','https://nodejs.org/en/feed/vulnerability.xml','A',60),
 ('The Hacker News','feed','https://feeds.feedburner.com/TheHackersNews','C',60),
 ('BleepingComputer','feed','https://www.bleepingcomputer.com/feed/','C',60),
 ('TWCERT/CC 資安新聞','feed','https://www.twcert.org.tw/tw/rss-104-1.xml','C',60);
