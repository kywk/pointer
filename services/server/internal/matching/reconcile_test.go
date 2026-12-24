package matching

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"testing"

	"pointer/server/internal/inventory"
	"pointer/server/internal/notification"
	"pointer/server/internal/platform"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

// breakDown lets every comparison fail until its attempts are used up.
func (c *company) breakDown() {
	c.Helper()
	broken := func(context.Context, *platform.Job) (any, error) { return nil, errors.New("injected") }
	for range 5 {
		testdb.Exec(c.T, c.api.DB, "UPDATE job SET run_at=now() WHERE state='queued'")
		platform.Drain(c.Context(), c.api.DB, platform.Lane{"sbom.import": inventory.Import, "match": broken})
	}
}

func (c *company) reconcile() {
	c.Helper()
	if err := Reconcile(c.Context(), c.api.DB); err != nil {
		c.Fatal(err)
	}
}

func (c *company) wants(query, want string) {
	c.Helper()
	if got := testapi.Value[string](c.api, "SELECT ("+query+")::text"); got != want {
		c.Errorf("got %s, want %s from %s", got, want, query)
	}
}

func (c *company) shows(comparison string) {
	c.Helper()
	assessed := fmt.Sprint(comparison == "done")
	service := c.owner.Do("GET", fmt.Sprintf("services/%d", c.service), nil, 200)
	project := c.owner.Do("GET", "projects", nil, 200)
	home := c.owner.Do("GET", "overview", nil, 200)
	for _, got := range [][2]string{{testapi.Get(service, "comparison"), comparison}, {testapi.Get(service, "assessed"), assessed},
		{testapi.Get(project, "items.0.comparison"), comparison},
		{testapi.Get(home, "inventory.comparison"), comparison}, {testapi.Get(home, "inventory.assessed"), assessed}} {
		if got[0] != got[1] {
			c.Errorf("shows %s, want %s", got[0], got[1])
		}
	}
}

func TestFailedComparisonRecovers(t *testing.T) {
	c := start(t)
	tell := func() {
		t.Helper()
		for range 2 {
			if err := notification.Alone(t.Context(), c.api.DB, notification.Matching); err != nil {
				t.Fatal(err)
			}
		}
	}
	age := func(minutes int) {
		testdb.Exec(t, c.api.DB, "UPDATE job SET finished_at=now()-$1*interval '1 minute' WHERE state='failed'", minutes)
	}
	const told = "SELECT count(*) FROM notification WHERE kind='matching'"
	const failed = "SELECT count(*) FROM job WHERE state='failed'"
	c.shows("missing")
	c.build("1.4")
	c.shows("missing")
	platform.Drain(t.Context(), c.api.DB, platform.Lane{"sbom.import": inventory.Import})
	c.shows("pending")
	c.breakDown()
	c.shows("failed")
	tell()
	c.wants(told, "1")
	c.wants("SELECT string_agg(p.name||n.detail,',') FROM notification n JOIN notification_recipient r ON r.notification_id=n.id JOIN account p ON p.id=r.account_id WHERE n.kind='matching'", "root{}")

	// The first pause takes five minutes and the next one ten. A second failure
	// belongs to the same outage.
	age(4)
	c.reconcile()
	c.wants(failed, "1")
	age(6)
	c.reconcile()
	c.wants(failed, "0")
	c.shows("failed")
	c.publish(advisory{source: "vendor", trust: "A", spans: below("1.5"), base: 9.8})
	c.current()
	c.breakDown()
	tell()
	c.wants(told, "1")
	age(6)
	c.reconcile()
	c.wants(failed, "1")
	age(61)
	c.reconcile()
	c.work()
	c.shows("done")
	c.wants("SELECT count(*) FROM alert WHERE closed_at IS NULL", "1")

	// An advisory that was never compared leaves every service in doubt.
	c.publish(advisory{source: "vendor", trust: "A", spans: below("1.6"), base: 9.8})
	c.breakDown()
	c.shows("failed")
	tell()
	c.wants(told, "2")
	testdb.Exec(t, c.api.DB, "UPDATE job SET failures=50 WHERE state='failed'")
	age(61)
	c.reconcile()
	c.work()
	c.shows("done")
}

func TestLostComparisonIsAddedOnce(t *testing.T) {
	c := start(t)
	c.build("1.4")
	platform.Drain(t.Context(), c.api.DB, platform.Lane{"sbom.import": inventory.Import})
	testdb.Exec(t, c.api.DB, "DELETE FROM job WHERE kind='match'")
	var workers sync.WaitGroup
	for range 2 {
		workers.Go(func() {
			for range 10 {
				if err := Reconcile(t.Context(), c.api.DB); err != nil {
					t.Error(err)
				}
			}
		})
	}
	workers.Wait()
	c.wants("SELECT count(*) FROM job WHERE kind='match'", "1")
	c.work()
	c.shows("done")
	c.reconcile()
	c.wants("SELECT count(*) FROM job WHERE kind='match'", "1")
}

// A job for an inventory that is gone would otherwise fail forever.
func TestRemovedInventoryNeedsNoComparison(t *testing.T) {
	c := start(t)
	testdb.Exec(t, c.api.DB, `INSERT INTO job(kind,payload) VALUES('match','{"revision":999999}')`)
	c.work()
	c.wants("SELECT state FROM job", "succeeded")
}

// A migration clears matched_at when the rules changed.
func TestOlderRulesAreAppliedAgain(t *testing.T) {
	c := start(t)
	c.build("1.4")
	c.publish(advisory{source: "vendor", trust: "A", spans: below("1.5"), base: 9.8})
	c.current()
	c.work()
	testdb.Exec(t, c.api.DB, "UPDATE assessment SET verdict='suspected',urgency='none',rule_version=$1,digest='old' WHERE vulnerability_id IS NOT NULL", ruleVersion-1)
	testdb.Exec(t, c.api.DB, "UPDATE sbom_revision SET matched_at=NULL")
	c.reconcile()
	c.work()
	c.want("b1.4 confirmed version_in_range immediate 9.8")
	c.wants("SELECT rule_version FROM assessment WHERE superseded_at IS NULL AND vulnerability_id IS NOT NULL", strconv.Itoa(ruleVersion))
	c.shows("done")
}
