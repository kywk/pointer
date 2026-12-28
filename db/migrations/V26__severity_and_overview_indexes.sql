-- V26__severity_and_overview_indexes.sql

-- 1. Open/active alerts by visible service, urgency, CVSS score, and KEV for
--    overview funnel, severity distribution bands, and priority alert sorting.
CREATE INDEX alert_active_overview
    ON alert(service_id, urgency, kev DESC, score DESC NULLS LAST, opened_at, id)
    WHERE closed_at IS NULL;

-- 2. Alert version -> assessment lookup for computing alertCodeUsageVerdict
--    and joining stage-2 verdicts onto active alerts.
CREATE INDEX alert_version_alert_assessment
    ON alert_version(alert_id, assessment_id)
    WHERE assessment_id IS NOT NULL;

-- 3. Active stage-2 code usage assessments by verdict for overview funnel
--    stage 3/4 counts and ?codeUsage=... filtering on /alerts and /assessments.
CREATE INDEX code_usage_verdict_active
    ON code_usage_assessment(verdict, assessment_id)
    WHERE superseded_at IS NULL;

-- 4. Active stage-1 assessments by revision and verdict for funnel / coverage
--    and unlisted_version unknown lookups.
CREATE INDEX assessment_active_verdict
    ON assessment(revision_id, verdict, urgency, score)
    WHERE superseded_at IS NULL;

-- 5. Public vulnerability severity / KEV / major filtering.
CREATE INDEX vulnerability_noted_severity
    ON vulnerability(score, kev, noted_at DESC, id DESC)
    WHERE noted_at IS NOT NULL;
