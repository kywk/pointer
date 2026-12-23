-- Where personal mail goes. Shared mailboxes belong to an audience instead.
ALTER TABLE account ADD COLUMN email text CHECK (length(email)<=254);

-- Company-wide channels, digest times and reminders. There is only one row.
CREATE TABLE notification_setting (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    version bigint NOT NULL DEFAULT 1,
    -- Host, port, security, username, sender and credentialId. Null turns mail off.
    mail jsonb,
    slack_credential_id bigint REFERENCES integration_credential,
    time_zone text NOT NULL DEFAULT 'Asia/Taipei',
    daily_at text NOT NULL DEFAULT '09:00',
    weekly_at text NOT NULL DEFAULT '09:00',
    weekly_day int NOT NULL DEFAULT 1 CHECK (weekly_day BETWEEN 0 AND 6), -- 0 is Sunday.
    -- Computed again when the schedule changes and after every digest.
    next_daily timestamptz,
    next_weekly timestamptz,
    last_daily timestamptz,
    last_weekly timestamptz,
    -- Hours without anyone taking over, and who hears about it. Empty turns reminders off.
    reminders jsonb NOT NULL DEFAULT '[{"hours":4,"to":"owners"},{"hours":24,"to":"security"},{"hours":48,"to":"management"}]'
);
INSERT INTO notification_setting DEFAULT VALUES;

-- One group of recipients with its channels. A service without its own row
-- uses the row of its owning team, or of security while no team owns it.
CREATE TABLE audience (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('team','service','security','management','system')),
    team_id bigint UNIQUE REFERENCES team,
    service_id bigint UNIQUE REFERENCES service,
    version bigint NOT NULL DEFAULT 1,
    -- A service returns to its team without losing the history of its own row.
    active boolean NOT NULL DEFAULT true,
    -- Chosen people of a service or of management. The others follow from roles.
    accounts bigint[] NOT NULL DEFAULT '{}',
    mail boolean NOT NULL DEFAULT true,
    mailboxes text[] NOT NULL DEFAULT '{}',
    slack_channel text,
    popups boolean NOT NULL DEFAULT true,
    CHECK ((kind='team') = (team_id IS NOT NULL)),
    CHECK ((kind='service') = (service_id IS NOT NULL))
);
CREATE UNIQUE INDEX audience_single ON audience(kind) WHERE team_id IS NULL AND service_id IS NULL;
INSERT INTO audience(kind) VALUES ('security'),('management'),('system');
INSERT INTO audience(kind, team_id) SELECT 'team', id FROM team;

CREATE FUNCTION service_audience(service bigint) RETURNS bigint LANGUAGE sql STABLE AS $$
    SELECT coalesce((SELECT a.id FROM audience a WHERE a.service_id=s.id AND a.active),
                    (SELECT a.id FROM audience a WHERE a.team_id=s.owner_id),
                    (SELECT a.id FROM audience a WHERE a.kind='security'))
    FROM service s WHERE s.id=service
$$;

-- People who receive news for an audience now, after changes of their roles.
CREATE FUNCTION audience_members(wanted bigint, owners boolean)
RETURNS TABLE(account_id bigint, email text) LANGUAGE sql STABLE AS $$
    SELECT p.id, p.email FROM audience a JOIN account p ON p.enabled AND CASE a.kind
        WHEN 'team' THEN EXISTS(SELECT FROM membership m WHERE m.team_id=a.team_id AND m.account_id=p.id AND (NOT owners OR m.role='team_owner'))
        WHEN 'service' THEN p.id=ANY(a.accounts) AND EXISTS(SELECT FROM visible_services(p.id) s WHERE s.id=a.service_id)
        WHEN 'management' THEN p.id=ANY(a.accounts)
        WHEN 'security' THEN 'security_admin'=ANY(p.roles)
        ELSE 'system_admin'=ANY(p.roles) END
    WHERE a.id=wanted
$$;

-- Addresses outside of Pointer. A reminder to the owners reaches the shared
-- mailbox only while no owner has an address.
CREATE FUNCTION audience_targets(wanted bigint, owners boolean)
RETURNS TABLE(channel text, target text) LANGUAGE sql STABLE AS $$
    WITH a AS (SELECT * FROM audience WHERE id=wanted), s AS (SELECT * FROM notification_setting),
     people AS (SELECT DISTINCT email FROM audience_members(wanted, owners) WHERE email IS NOT NULL)
    SELECT 'mail', email FROM people, a, s WHERE a.mail AND s.mail IS NOT NULL
    UNION SELECT 'mail', box FROM a, s, unnest(a.mailboxes) box
     WHERE a.mail AND s.mail IS NOT NULL AND NOT (owners AND EXISTS(SELECT FROM people))
    UNION SELECT 'slack', a.slack_channel FROM a, s WHERE a.slack_channel IS NOT NULL AND s.slack_credential_id IS NOT NULL
$$;

ALTER TABLE notice ADD COLUMN handled_at timestamptz;
CREATE INDEX notice_waiting ON notice(id) WHERE handled_at IS NULL;

-- One message to one audience. It can cover several alerts of a vulnerability.
CREATE TABLE notification (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('alert','reminder','daily','weekly','channel','source','test')),
    -- Names the occasion, so that it is announced once even after a restart.
    occasion text NOT NULL UNIQUE,
    audience_id bigint NOT NULL REFERENCES audience,
    owners boolean NOT NULL DEFAULT false, -- Only the owners of the team.
    vulnerability_id bigint REFERENCES vulnerability,
    urgency text CHECK (urgency IN ('immediate','daily','watch')),
    score numeric(3,1),
    kev boolean NOT NULL DEFAULT false,
    hours int, -- Of a reminder.
    since timestamptz, -- Start of the period of a digest, which ends at until.
    until timestamptz,
    detail jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK ((kind IN ('alert','reminder')) = (vulnerability_id IS NOT NULL AND urgency IS NOT NULL)),
    CHECK ((kind='reminder') = (hours IS NOT NULL)),
    CHECK ((kind IN ('daily','weekly')) = (since IS NOT NULL AND until IS NOT NULL))
);
CREATE TABLE notification_alert (
    notification_id bigint NOT NULL REFERENCES notification,
    alert_id bigint NOT NULL REFERENCES alert,
    event text NOT NULL,
    PRIMARY KEY(notification_id, alert_id)
);
CREATE INDEX notification_alert_alert ON notification_alert(alert_id);

-- The copy of one person. Reading it says nothing about the alert.
CREATE TABLE notification_recipient (
    account_id bigint NOT NULL REFERENCES account,
    notification_id bigint NOT NULL REFERENCES notification,
    read_at timestamptz,
    popup boolean NOT NULL,
    shown_at timestamptz, -- When a browser took it for a popup.
    PRIMARY KEY(account_id, notification_id)
);
CREATE INDEX notification_unread ON notification_recipient(account_id, notification_id) WHERE read_at IS NULL;

-- A reminder counts from the moment the alert began to wait at this urgency.
CREATE TABLE alert_reminder (
    alert_id bigint NOT NULL REFERENCES alert,
    since timestamptz NOT NULL,
    hours int NOT NULL,
    notification_id bigint NOT NULL REFERENCES notification,
    PRIMARY KEY(alert_id, since, hours)
);

-- One channel and address of a notification. Each one is retried by itself.
CREATE TABLE delivery (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    notification_id bigint NOT NULL REFERENCES notification,
    channel text NOT NULL CHECK (channel IN ('mail','slack')),
    target text NOT NULL,
    version bigint NOT NULL DEFAULT 1,
    -- Unknown means that the other side may have accepted it. Only a person decides then.
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','sending','sent','failed','unknown','skipped')),
    tries int NOT NULL DEFAULT 0, -- Since the first or the last manual start.
    next_at timestamptz DEFAULT now(),
    lease_until timestamptz,
    started_by bigint REFERENCES account, -- Who asked for the next try by hand.
    receipt text,
    error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    UNIQUE(notification_id, channel, target),
    CHECK ((state='pending') = (next_at IS NOT NULL)),
    CHECK ((state='sending') = (lease_until IS NOT NULL))
);
CREATE INDEX delivery_due ON delivery(next_at) WHERE state='pending';
CREATE INDEX delivery_lease ON delivery(lease_until) WHERE state='sending';
CREATE TABLE delivery_attempt (
    delivery_id bigint NOT NULL REFERENCES delivery,
    number int NOT NULL,
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    result text CHECK (result IN ('sent','failed','unknown')),
    error text,
    account_id bigint REFERENCES account, -- Who started it by hand.
    PRIMARY KEY(delivery_id, number)
);

-- A digest reads what arrived during its period.
CREATE INDEX document_revision_fetched ON document_revision(fetched_at);

-- News from before this version stays in the alert list. Only what still waits
-- for somebody is announced.
UPDATE notice n SET handled_at=now() FROM alert a WHERE a.id=n.alert_id AND a.state<>'open';
