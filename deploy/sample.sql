-- Execute in an existing restricted DBA collector, never on the pager host.
BEGIN READ ONLY;
SET LOCAL statement_timeout = '5s';
-- An escalation can happen long after opening. Later reminders and retries
-- must neither restart the clock nor stand in for the first alert.
WITH urgent AS (
    SELECT alert_id, min(created_at) AS confirmed, bool_or(handled_at IS NULL) AS waiting
    FROM notice
    WHERE urgency='immediate'
    GROUP BY alert_id
    HAVING min(created_at) >= now()-interval '1 day'
), first_dispatch AS (
    SELECT u.alert_id, u.confirmed, min(t.dispatched_at) AS sent,
           bool_or(t.result IN ('sent','unknown') OR d.state IN ('held','unknown','sent')) AS uncertain
    FROM urgent u
    JOIN alert a ON a.id=u.alert_id
    LEFT JOIN notification_alert n ON n.alert_id=u.alert_id
    LEFT JOIN notification msg ON msg.id=n.notification_id AND msg.kind='alert' AND msg.urgency='immediate'
    LEFT JOIN delivery d ON d.notification_id=msg.id
    LEFT JOIN delivery_attempt t ON t.delivery_id=d.id
    GROUP BY u.alert_id,u.confirmed,u.waiting,a.closed_at
    -- Until routing finishes, count queue time. Afterwards exclude inbox-only
    -- alerts and destinations skipped before any attempt.
    HAVING (u.waiting AND a.closed_at IS NULL) OR bool_or(d.state<>'skipped' OR t.number IS NOT NULL)
), latency AS (
    -- A lost reply does not erase a witnessed write. Without that evidence,
    -- a possible handoff is unknown. Never hide a known breach behind it.
    SELECT max(extract(epoch FROM coalesce(sent,now())-confirmed))
               FILTER (WHERE sent IS NOT NULL OR uncertain IS NOT TRUE) AS seconds,
           bool_or(sent IS NULL AND uncertain) AS missing
    FROM first_dispatch
)
SELECT json_build_object(
    'at',to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'heartbeatSeconds',(SELECT extract(epoch FROM now()-max(last_run)) FROM worker_heartbeat
        WHERE stopped_at IS NULL AND version=:'version'),
    'missedPeriods',(SELECT max(extract(epoch FROM now()-coalesce(last_success,active_since))/(60*interval_minutes))
        FROM source WHERE enabled),
    'firstSeconds',(SELECT CASE WHEN seconds>60 THEN seconds WHEN missing THEN NULL ELSE coalesce(seconds,0) END FROM latency),
    'oldestSeconds',coalesce(extract(epoch FROM now()-min(created_at) FILTER (WHERE state='pending')),0),
    'retries',count(*) FILTER (WHERE state='pending' AND tries>0),
    'unknown',count(*) FILTER (WHERE state IN ('held','unknown'))
) FROM delivery;
COMMIT;
