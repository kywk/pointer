CREATE TABLE account (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL UNIQUE,
    password_hash text,
    totp bytea,
    last_step bigint NOT NULL DEFAULT -1,
    roles text[] NOT NULL DEFAULT '{}',
    enabled boolean NOT NULL DEFAULT true,
    version bigint NOT NULL DEFAULT 1,
    CHECK (roles <@ ARRAY['system_admin','security_admin']),
    CHECK (password_hash IS NULL OR cardinality(roles)=0 OR totp IS NOT NULL)
);
CREATE TABLE external_identity (
    account_id bigint PRIMARY KEY REFERENCES account,
    issuer text NOT NULL,
    subject text NOT NULL,
    UNIQUE(issuer, subject)
);
CREATE TABLE login_attempt (
    handle bytea PRIMARY KEY,
    failures int NOT NULL DEFAULT 0,
    expires_at timestamptz NOT NULL
);
CREATE TABLE login_challenge (
    digest bytea PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES account,
    expires_at timestamptz NOT NULL DEFAULT now() + interval '3 minutes'
);
CREATE TABLE web_session (
    digest bytea PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES account,
    mfa boolean NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX session_account ON web_session(account_id);
CREATE INDEX challenge_account ON login_challenge(account_id);

CREATE TABLE team (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL UNIQUE
);
CREATE TABLE membership (
    account_id bigint REFERENCES account,
    team_id bigint REFERENCES team,
    role text NOT NULL CHECK (role IN ('team_owner','developer','viewer')),
    PRIMARY KEY(account_id, team_id)
);
CREATE TABLE project (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL,
    team_id bigint NOT NULL REFERENCES team,
    UNIQUE(team_id, name)
);
CREATE TABLE service (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL,
    project_id bigint NOT NULL REFERENCES project,
    owner_id bigint REFERENCES team,
    version bigint NOT NULL DEFAULT 1,
    UNIQUE(project_id, name)
);
CREATE TABLE service_grant (
    service_id bigint REFERENCES service,
    team_id bigint REFERENCES team,
    PRIMARY KEY(service_id, team_id)
);
CREATE INDEX grant_team ON service_grant(team_id);

-- Evaluate membership before filtering, paging or aggregating service data.
CREATE FUNCTION visible_services(viewer_id bigint)
RETURNS TABLE(id bigint, name text, project_id bigint, owner_id bigint, version bigint,
              can_manage boolean, can_deploy boolean, can_work boolean)
LANGUAGE sql STABLE AS $$
    SELECT s.id, s.name, s.project_id, s.owner_id, s.version,
           permissions.owns, permissions.owns OR permissions.security,
           permissions.works OR permissions.security
    FROM service s CROSS JOIN LATERAL (
        SELECT 'security_admin'=ANY(a.roles) AS security,
               coalesce(bool_or(m.team_id=s.owner_id AND m.role='team_owner'),false) AS owns,
               coalesce(bool_or(m.role IN ('team_owner','developer')),false) AS works,
               count(m.team_id)>0 AS member
        FROM account a LEFT JOIN membership m ON m.account_id=a.id AND
           (m.team_id=s.owner_id OR EXISTS(SELECT FROM service_grant g
               WHERE g.service_id=s.id AND g.team_id=m.team_id))
        WHERE a.id=viewer_id AND a.enabled GROUP BY a.id
    ) permissions
    WHERE permissions.security OR permissions.member
$$;

CREATE TABLE integration_credential (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL UNIQUE,
    kind text NOT NULL CHECK (kind IN ('cd','smtp','slack','ai')),
    service_id bigint REFERENCES service,
    environment text,
    ciphertext bytea,
    version bigint NOT NULL DEFAULT 1,
    revoked_at timestamptz,
    last_used_at timestamptz,
    CHECK ((kind='cd' AND service_id IS NOT NULL AND environment IS NOT NULL)
        OR (kind<>'cd' AND service_id IS NULL AND environment IS NULL))
);
CREATE TABLE audit_event (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor text NOT NULL,
    action text NOT NULL,
    target text NOT NULL,
    result text NOT NULL,
    happened_at timestamptz NOT NULL DEFAULT now()
);
