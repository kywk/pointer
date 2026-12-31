-- Execute in an existing restricted DBA collector, never on the pager host.
BEGIN READ ONLY;
SET LOCAL statement_timeout = '5s';
WITH first_attempt AS (
    SELECT a.id, a.opened_at, min(t.started_at) AS sent
    FROM alert a
    LEFT JOIN notification_alert n ON n.alert_id=a.id
    LEFT JOIN delivery d ON d.notification_id=n.notification_id
    LEFT JOIN delivery_attempt t ON t.delivery_id=d.id
    WHERE a.urgency='immediate' AND a.opened_at >= now()-interval '1 day'
    GROUP BY a.id
)
SELECT json_build_object(
    'at',to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'heartbeatSeconds',(SELECT extract(epoch FROM now()-max(last_run)) FROM worker_heartbeat
        WHERE stopped_at IS NULL AND version=:'version'),
    'missedPeriods',(SELECT max(extract(epoch FROM now()-coalesce(last_success,active_since))/(60*interval_minutes))
        FROM source WHERE enabled),
    'firstSeconds',(SELECT coalesce(max(extract(epoch FROM coalesce(sent,now())-opened_at)),0) FROM first_attempt),
    'oldestSeconds',coalesce(extract(epoch FROM now()-min(created_at) FILTER (WHERE state='pending')),0),
    'retries',count(*) FILTER (WHERE state='pending' AND tries>0),
    'unknown',count(*) FILTER (WHERE state IN ('held','unknown'))
) FROM delivery;
COMMIT;
