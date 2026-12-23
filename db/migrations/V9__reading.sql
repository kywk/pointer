-- What the present documents say about a vulnerability. Lists and the home
-- page read this summary, so that they need not visit every document.
ALTER TABLE vulnerability
    ADD COLUMN title text,
    ADD COLUMN score numeric(3,1), -- The highest of the reviewed sources.
    ADD COLUMN kev boolean NOT NULL DEFAULT false,
    -- A reviewed source describes it. Until then it is only talked about.
    ADD COLUMN confirmed boolean NOT NULL DEFAULT false,
    ADD COLUMN withdrawn boolean NOT NULL DEFAULT false,
    ADD COLUMN published_at timestamptz,
    ADD COLUMN updated_at timestamptz,
    -- The last change worth reading: publication, confirmation, a higher
    -- severity class, known exploitation or a further affected product.
    ADD COLUMN noted_at timestamptz,
    -- Since when it is critical, or known as exploited.
    ADD COLUMN major_at timestamptz;
CREATE INDEX vulnerability_noted ON vulnerability(noted_at, id) WHERE noted_at IS NOT NULL;
CREATE INDEX vulnerability_major ON vulnerability(major_at, id) WHERE major_at IS NOT NULL;

-- The headline speaks of an attack that already happens. This decides which
-- unproven news deserves a warning, and proves nothing by itself.
ALTER TABLE document ADD COLUMN exploitation boolean NOT NULL GENERATED ALWAYS AS (kind='article' AND coalesce(search @@ to_tsquery('english',
    'zeroday:A | (zero:A | 0:A) <-> day:A | exploit:A & (active:A | attack:A | wild:A | hacker:A) | 零時:A & 時差:A | 零日:A | (遭利:A | 遭駭:A) & 利用:A'), false)) STORED;
-- From an affected package back to the document that states it now.
CREATE UNIQUE INDEX document_current ON document(revision_id);
CREATE INDEX document_article ON document(id) WHERE kind='article';
CREATE INDEX document_exploitation ON document(id) WHERE exploitation;

-- Severity classes as readers choose them: that class and everything above.
CREATE FUNCTION severity_floor(severity text) RETURNS numeric LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE severity WHEN 'critical' THEN 9.0 WHEN 'high' THEN 7.0 WHEN 'medium' THEN 4.0 WHEN 'low' THEN 0.1 END
$$;
CREATE FUNCTION severity_class(score numeric) RETURNS int LANGUAGE sql IMMUTABLE AS $$
    SELECT coalesce(width_bucket(score, '{0.1,4,7,9}'::numeric[]), -1)
$$;

-- Brings the summaries up to date after documents or the trust in a source
-- changed. Known says that the source had finished its first load before.
-- Otherwise its archive would be news, so its own dates count.
CREATE FUNCTION summarize_vulnerabilities(wanted bigint[], known boolean) RETURNS void LANGUAGE sql AS $$
    WITH fact AS (
        SELECT v.id, v.key, d.id AS document, d.kind, d.external_id, r.id AS revision, r.title, r.published_at, r.modified_at, r.fetched_at, r.withdrawn,
               s.trust<>'C' AS reviewed,
               (SELECT max(base) FROM score_revision WHERE revision_id=r.id AND cvss<>'2.0') AS score
        FROM vulnerability v JOIN document_vulnerability l ON l.vulnerability_id=v.id JOIN document d ON d.id=l.document_id
        JOIN document_revision r ON r.id=d.revision_id JOIN source s ON s.id=d.source_id WHERE v.id=ANY(wanted)
    ), summary AS (
        SELECT id,
               (array_agg(title ORDER BY withdrawn, kind='article', NOT reviewed, starts_with(title, key), external_id<>key, document))[1] AS title,
               max(score) FILTER (WHERE reviewed AND NOT withdrawn AND kind<>'article') AS score,
               coalesce(bool_or(kind='kev') FILTER (WHERE reviewed AND NOT withdrawn), false) AS kev,
               max(published_at) FILTER (WHERE reviewed AND NOT withdrawn AND kind='kev') AS listed_at,
               coalesce(bool_or(reviewed AND NOT withdrawn), false) AS confirmed,
               coalesce(bool_and(withdrawn) FILTER (WHERE kind<>'article'), false) AS withdrawn,
               coalesce(min(published_at) FILTER (WHERE kind='vulnerability'), min(published_at)) AS published_at,
               least(now(), coalesce(max(coalesce(modified_at, published_at, fetched_at)) FILTER (WHERE kind<>'article'), max(coalesce(published_at, fetched_at)))) AS updated_at
        FROM fact GROUP BY id
    ), change AS (
        SELECT v.id AS target, s.*, s.kev OR coalesce(s.score>=9, false) AS major, s.kev AND NOT v.kev AS listed,
               v.noted_at IS NULL OR s.confirmed AND NOT v.confirmed OR s.kev AND NOT v.kev
               OR severity_class(s.score)>severity_class(v.score)
               -- The revisions of this transaction name a package that no earlier one did.
               OR EXISTS(SELECT FROM fact f JOIN affected_package a ON a.revision_id=f.revision WHERE f.id=v.id AND f.fetched_at=now() AND NOT EXISTS(
                    SELECT FROM fact g JOIN document_revision h ON h.document_id=g.document AND h.fetched_at<now()
                    JOIN affected_package b ON b.revision_id=h.id AND b.package_key=a.package_key WHERE g.id=v.id)) AS news,
               CASE WHEN known OR e.at>now()-interval '1 day' THEN now() ELSE least(now(), coalesce(e.at, s.updated_at)) END AS at
        FROM vulnerability v LEFT JOIN summary s ON s.id=v.id
        CROSS JOIN LATERAL (SELECT CASE WHEN s.kev AND NOT v.kev THEN s.listed_at ELSE s.published_at END AS at) e WHERE v.id=ANY(wanted)
    )
    UPDATE vulnerability v SET title=c.title, score=c.score, kev=coalesce(c.kev, false), confirmed=coalesce(c.confirmed, false),
        withdrawn=coalesce(c.withdrawn, false), published_at=c.published_at, updated_at=c.updated_at,
        noted_at=CASE WHEN c.updated_at IS NULL THEN NULL WHEN c.news THEN greatest(v.noted_at, c.at) ELSE v.noted_at END,
        major_at=CASE WHEN NOT coalesce(c.major, false) THEN NULL WHEN v.major_at IS NULL OR c.listed THEN c.at ELSE v.major_at END
    FROM change c WHERE v.id=c.target
$$;

-- News as readers see it. Without a reviewed source behind it, a report about
-- a vulnerability or an attack still waits for confirmation.
CREATE VIEW article AS
    SELECT d.id, d.source_id, d.search, d.exploitation, s.name AS source, s.trust, r.title, r.body, r.url, r.published_at, r.withdrawn,
           least(coalesce(r.published_at, r.fetched_at), r.fetched_at) AS at,
           s.trust='C' AND NOT r.withdrawn AND CASE WHEN EXISTS(SELECT FROM document_vulnerability l WHERE l.document_id=d.id)
               THEN NOT EXISTS(SELECT FROM document_vulnerability l JOIN vulnerability v ON v.id=l.vulnerability_id WHERE l.document_id=d.id AND v.confirmed)
               ELSE d.exploitation END AS unconfirmed
    FROM document d JOIN document_revision r ON r.id=d.revision_id JOIN source s ON s.id=d.source_id WHERE d.kind='article';

-- Names as people type them. The last part of a key is the bare package name.
CREATE INDEX affected_package_bare ON affected_package(lower(substring(package_key FROM '[^/]+$')));
CREATE INDEX affected_package_vendor ON affected_package(split_part(package_key, '/', 2)) WHERE package_key LIKE 'cpe/%';

-- Topics that one person or a team follows. They select public intelligence
-- and never touch the assessment of a service.
CREATE TABLE watchlist (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL,
    account_id bigint REFERENCES account,
    team_id bigint REFERENCES team,
    severity text CHECK (severity IN ('low','medium','high','critical')),
    notify boolean NOT NULL DEFAULT true,
    version bigint NOT NULL DEFAULT 1,
    created_by bigint NOT NULL REFERENCES account,
    created_at timestamptz NOT NULL DEFAULT now(),
    -- What was known before is no news. An edited list starts again.
    starts_at timestamptz NOT NULL DEFAULT now(),
    checked_at timestamptz NOT NULL DEFAULT now(),
    next_check timestamptz NOT NULL DEFAULT now(),
    -- Notifications keep pointing at a list that was given up.
    deleted_at timestamptz,
    CHECK (num_nonnulls(account_id, team_id)=1)
);
CREATE INDEX watchlist_due ON watchlist(next_check) WHERE deleted_at IS NULL AND notify;
CREATE INDEX watchlist_account ON watchlist(account_id) WHERE deleted_at IS NULL;
CREATE INDEX watchlist_team ON watchlist(team_id) WHERE deleted_at IS NULL;
CREATE TABLE watch_term (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    watchlist_id bigint NOT NULL REFERENCES watchlist,
    kind text NOT NULL CHECK (kind IN ('product','package','vendor','keyword','category','vulnerability')),
    value text NOT NULL,
    query tsquery, -- Words to find in a document.
    names text[] NOT NULL DEFAULT '{}', -- Spellings in package keys.
    UNIQUE(watchlist_id, kind, value)
);

CREATE FUNCTION visible_watchlists(viewer bigint) RETURNS TABLE(id bigint, can_manage boolean) LANGUAGE sql STABLE AS $$
    SELECT w.id, w.account_id IS NOT NULL OR m.role='team_owner' FROM watchlist w
    LEFT JOIN membership m ON m.team_id=w.team_id AND m.account_id=viewer
    WHERE w.deleted_at IS NULL AND (w.account_id=viewer OR m.account_id IS NOT NULL)
$$;

-- Documents that a term finds by their text or by the packages they name.
CREATE FUNCTION watched_documents(list bigint) RETURNS TABLE(id bigint) LANGUAGE sql STABLE AS $$
    SELECT d.id FROM watch_term t JOIN document d ON d.search @@ t.query WHERE t.watchlist_id=list
    UNION SELECT d.id FROM watch_term t JOIN affected_package a ON a.package_key=t.value JOIN document d ON d.revision_id=a.revision_id
     WHERE t.watchlist_id=list AND t.kind='package'
    UNION SELECT d.id FROM watch_term t JOIN affected_package a ON lower(substring(a.package_key FROM '[^/]+$'))=ANY(t.names) JOIN document d ON d.revision_id=a.revision_id
     WHERE t.watchlist_id=list AND t.kind IN ('product','package')
    UNION SELECT d.id FROM watch_term t JOIN affected_package a ON split_part(a.package_key, '/', 2)=ANY(t.names) AND a.package_key LIKE 'cpe/%'
     JOIN document d ON d.revision_id=a.revision_id WHERE t.watchlist_id=list AND t.kind='vendor'
$$;
CREATE FUNCTION watched_vulnerabilities(list bigint) RETURNS TABLE(id bigint) LANGUAGE sql STABLE AS $$
    SELECT v.id FROM watchlist w JOIN vulnerability v ON v.noted_at IS NOT NULL AND (w.severity IS NULL OR v.kev OR v.score>=severity_floor(w.severity))
    WHERE w.id=list AND (NOT EXISTS(SELECT FROM watch_term t WHERE t.watchlist_id=list) OR v.id IN (
        SELECT l.vulnerability_id FROM watched_documents(list) m JOIN document d ON d.id=m.id AND d.kind<>'article' JOIN document_vulnerability l ON l.document_id=d.id
        UNION SELECT x.id FROM watch_term t JOIN vulnerability x ON x.key=t.value WHERE t.watchlist_id=list AND t.kind='vulnerability'
        UNION SELECT x.vulnerability_id FROM watch_term t JOIN vulnerability_alias x ON x.alias=t.value WHERE t.watchlist_id=list AND t.kind='vulnerability'))
$$;
-- Reports that mention a topic, or a vulnerability that the list follows.
CREATE FUNCTION watched_articles(list bigint) RETURNS TABLE(id bigint) LANGUAGE sql STABLE AS $$
    SELECT d.id FROM watchlist w JOIN watched_documents(list) m ON true JOIN document d ON d.id=m.id AND d.kind='article'
    WHERE w.id=list AND (w.severity IS NULL OR d.exploitation OR EXISTS(SELECT FROM document_vulnerability l JOIN vulnerability v ON v.id=l.vulnerability_id
        WHERE l.document_id=d.id AND (v.kev OR v.score>=severity_floor(w.severity))))
    UNION SELECT d.id FROM document d JOIN document_vulnerability l ON l.document_id=d.id WHERE d.kind='article' AND l.vulnerability_id IN (SELECT id FROM watched_vulnerabilities(list))
$$;

-- News for a list goes to one person or to the members of a team. A warning
-- tells the security team about an unproven report.
ALTER TABLE notification DROP CONSTRAINT notification_kind_check;
ALTER TABLE notification
    ALTER COLUMN audience_id DROP NOT NULL,
    ADD COLUMN watchlist_id bigint REFERENCES watchlist,
    ADD CONSTRAINT notification_kind_check CHECK (kind IN ('alert','reminder','daily','weekly','channel','source','test','watch','warning')),
    ADD CHECK ((kind='watch') = (watchlist_id IS NOT NULL)),
    ADD CHECK (audience_id IS NOT NULL OR kind='watch');
CREATE TABLE notification_item (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    notification_id bigint NOT NULL REFERENCES notification,
    vulnerability_id bigint REFERENCES vulnerability,
    document_id bigint REFERENCES document,
    -- As announced. Only a higher class or known exploitation is news again.
    score numeric(3,1),
    kev boolean NOT NULL DEFAULT false,
    CHECK (num_nonnulls(vulnerability_id, document_id)=1),
    UNIQUE(notification_id, vulnerability_id),
    UNIQUE(notification_id, document_id)
);
CREATE INDEX notification_item_vulnerability ON notification_item(vulnerability_id) WHERE vulnerability_id IS NOT NULL;
CREATE INDEX notification_item_document ON notification_item(document_id) WHERE document_id IS NOT NULL;
CREATE INDEX notification_watchlist ON notification(watchlist_id) WHERE watchlist_id IS NOT NULL;

SELECT summarize_vulnerabilities(array_agg(id), false) FROM vulnerability GROUP BY id/1000;
