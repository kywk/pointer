package alerts_test

import (
	"fmt"
	"testing"

	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

func TestRemediationHistory(t *testing.T) {
	t.Setenv("AUTO_REMEDIATION", "false")
	c := start(t)
	c.build("b14", "1.4")
	c.build("b15", "1.5")
	c.publish("vendor", "1.5", 9.8)
	c.deploy(true, "b14")
	c.deploy(true, "b15")
	const path = "alerts/2/remediations"
	c.is(c.viewer.Do("GET", path, nil, 200), "total", "0")

	// Insert out of effective order and tie the two newest records.
	testdb.Exec(t, c.api.DB, `
INSERT INTO alert_remediation(alert_id,service_id,environment_id,vulnerability_id,source,
 effective_at,observed_at,received_at,report_id,invalidated_at,invalid_reason)
SELECT a.id,a.service_id,a.environment_id,a.vulnerability_id,'automatic',
 r.observed_at - lag_hours * interval '1 hour',r.observed_at,r.received_at,r.id,
 CASE WHEN seq<>2 THEN now() END,CASE WHEN seq<>2 THEN 'still_affected' END
 FROM alert a JOIN deployment_report r ON r.environment_id=a.environment_id
 CROSS JOIN (VALUES (1,0),(2,0),(3,1)) t(seq,lag_hours) WHERE a.id=2 AND r.id=2 ORDER BY seq;
INSERT INTO alert_remediation_detail(remediation_id,side,build_id,build_name,version,commit_sha,
 revision_id,purl,component_version,reason,assessment_id,artifact_type,artifact_digest)
SELECT 2,side,b.id,b.name,b.version,'abc',b.revision_id,'pkg:maven/org.example/ledger@'||v,v,reason,
 1,'jar','sha256:'||repeat('a',64) FROM build b JOIN (VALUES
 ('before','b14','1.4','version_in_range'),('after','b15','1.5','version_fixed'),
 ('after','b15','1.6','version_fixed')) d(side,name,v,reason) ON b.name=d.name`)

	first := c.viewer.Do("GET", path+"?limit=1", nil, 200)
	c.is(first, "total", "3")
	c.is(first, "items.0.id", "2")
	c.is(first, "items.0.invalidatedAt", "<nil>")
	c.is(first, "items.0.details.0.buildName", "b14")
	c.is(first, "items.0.details.1.componentVersion", "1.5")
	c.is(first, "items.0.details.2.componentVersion", "1.6")
	next := path + "?cursor=" + testapi.Get(first, "nextCursor")
	for _, client := range []*testapi.Client{c.other, c.api.Root} {
		denied := client.Do("GET", next, nil, 404)
		if _, leaked := denied["total"]; leaked {
			t.Fatal("unauthorized total")
		}
	}
	last := c.security.Do("GET", next, nil, 200)
	c.is(last, "items.0.id", "1")
	c.is(last, "items.0.invalidReason", "still_affected")
	c.is(last, "items.1.id", "3")
	c.is(last, "nextCursor", "<nil>")
	reports := fmt.Sprintf("services/%d/deployments/reports?report=%s", c.service, testapi.Get(first, "items.0.reportId"))
	c.is(c.viewer.Do("GET", reports, nil, 200), "total", "1")
	c.other.Do("GET", reports, nil, 404)
}
