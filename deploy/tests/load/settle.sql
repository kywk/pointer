-- History that a running company would have. News of the first load stays out
-- of the mail, and part of the alerts is already in work.
UPDATE notice SET handled_at=now() WHERE handled_at IS NULL;
UPDATE alert SET opened_at=now()-(id%60)*interval '1 day'-interval '1 hour',waiting_since=now()-interval '1 minute' WHERE state='open';
UPDATE alert a SET state=CASE WHEN a.id%5=1 THEN 'acknowledged' ELSE 'working' END,waiting_since=NULL,
 assignee_id=(SELECT min(m.account_id) FROM membership m JOIN service s ON s.owner_id=m.team_id WHERE s.id=a.service_id AND m.role<>'viewer') WHERE a.id%5 IN (1,2);
INSERT INTO audience(kind,team_id) SELECT 'team',id FROM team ON CONFLICT DO NOTHING;
UPDATE audience SET slack_channel='C0'||lpad(id::text,6,'0') WHERE kind IN ('team','security');
-- Reminders and digests would mix with the measured deliveries.
UPDATE notification_setting SET reminders='[]',next_daily=now()+interval '1 day',next_weekly=now()+interval '6 days';
VACUUM ANALYZE;
SELECT 'services '||(SELECT count(*) FROM service)||', accounts '||(SELECT count(*) FROM account WHERE name LIKE 'load-%')||', teams '||(SELECT count(*) FROM team)||
 ', components '||(SELECT count(*) FROM component_occurrence)||', dependencies '||(SELECT count(*) FROM dependency_edge)||', vulnerabilities '||(SELECT count(*) FROM vulnerability)||
 ', documents '||(SELECT count(*) FROM document)||', judgements '||(SELECT count(*) FROM assessment)||', alerts '||(SELECT count(*) FROM alert)||', database '||pg_size_pretty(pg_database_size(current_database()));
