package deployment

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"pointer/server/internal/identity"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

// bench stores reports in one transaction, without the checks of the routes.
type bench struct {
	*testing.T
	*identity.Call
	db          *pgxpool.Pool
	environment int64
}

// begin opens the transaction in which the next reports are stored.
func (b *bench) begin() {
	b.Helper()
	tx, err := b.db.Begin(b.Call)
	if err != nil {
		b.Fatal(err)
	}
	b.Tx = tx
	b.Cleanup(func() { tx.Rollback(context.Background()) })
}

func newBench(t *testing.T) func(t *testing.T) *bench {
	db := testdb.New(t)
	api := testapi.New(t, db)
	team := api.Root.Create("teams", map[string]any{"name": "付款組"})
	owner := api.Member("owner", team, "team_owner")
	service := owner.Create("services", map[string]any{"name": "付款", "projectId": owner.Create("projects", map[string]any{"name": "商城", "teamId": team})})
	testdb.Exec(t, db, "INSERT INTO integration_credential(name,kind,service_id,environment) VALUES('cd','cd',$1,'x')", service)
	return func(t *testing.T) *bench {
		req, _ := http.NewRequest("POST", "/", nil)
		b := &bench{T: t, Call: &identity.Call{Context: t.Context(), Req: req}, db: db}
		b.begin()
		// Reports about one service take turns, so each bench has its own.
		var own int64
		b.scan(&own, "INSERT INTO service(name,project_id,owner_id) SELECT gen_random_uuid(),project_id,owner_id FROM service WHERE id=$1 RETURNING id", service)
		req.SetPathValue("id", fmt.Sprint(own))
		b.scan(&b.environment, "INSERT INTO environment(service_id,name,production) VALUES($1,'x',true) RETURNING id", own)
		return b
	}
}

func (b *bench) scan(to any, query string, args ...any) {
	b.Helper()
	if err := b.Tx.QueryRow(b.Call, query, args...).Scan(to); err != nil {
		b.Fatalf("%v in %s", err, query)
	}
}

func (b *bench) exec(query string, args ...any) {
	b.Helper()
	if _, err := b.Tx.Exec(b.Call, query, args...); err != nil {
		b.Fatalf("%v in %s", err, query)
	}
}

func (b *bench) add(r report) report {
	b.Helper()
	kind := "snapshot"
	if r.Action != "" {
		kind = "event"
	}
	b.scan(&r.ID, `INSERT INTO deployment_report(environment_id,source,kind,external_id,action,complete,digest,observed_at,credential_id,account_id,evidence)
 SELECT $1,$2,$3,gen_random_uuid(),nullif($4,''),$5,'x',$6,CASE WHEN $2='cd' THEN (SELECT min(id) FROM integration_credential) END,
  CASE WHEN $2='manual' THEN (SELECT min(id) FROM account) END,CASE WHEN $2='manual' THEN 'x' END RETURNING id`,
		b.environment, r.Source, kind, r.Action, r.Complete, r.Observed)
	list, _ := json.Marshal(append([]member{}, r.Members...))
	b.exec(`INSERT INTO deployment_member(report_id,build_name,image_digest,instances)
 SELECT $1,"buildId",nullif("imageDigest",''),count FROM jsonb_to_recordset($2) x("buildId" text,"imageDigest" text,count int)`, r.ID, string(list))
	if err := refresh(b.Call, b.environment, true, r); err != nil {
		b.Fatal(err)
	}
	return r
}

// state is what the database holds, in the form that expected returns.
func (b *bench) state() (text string) {
	b.Helper()
	b.scan(&text, `SELECT jsonb_build_array(state,extract(epoch FROM complete_at)::bigint,conflicts,(SELECT coalesce(jsonb_agg(jsonb_build_array(build_name,
 coalesce(image_digest,''),instances,status,extract(epoch FROM observed_at)::bigint,report_id) ORDER BY build_name COLLATE "C"),'[]')
 FROM deployed_version WHERE environment_id=e.id))::text FROM environment e WHERE id=$1`, b.environment)
	return text
}

// expected derives the state from the whole history.
func expected(b *bench, all []report) string {
	v := derive(all)
	var at *int64
	if v.CompleteAt != nil {
		at = new(int64)
		*at = v.CompleteAt.Unix()
	}
	versions := []any{}
	for _, x := range v.Versions {
		versions = append(versions, []any{x.Build, x.Image, x.Instances, x.Status, x.Observed.Unix(), x.Report})
	}
	if v.Conflicts == nil {
		v.Conflicts = []conflict{}
	}
	content, _ := json.Marshal([]any{v.State, at, v.Conflicts, versions})
	var text string
	b.scan(&text, "SELECT $1::jsonb::text", string(content))
	return text
}

// The state after each report equals the one derived from the whole history,
// whatever the order, the source and the contradictions.
func TestStateFollowsHistory(t *testing.T) {
	open := newBench(t)
	for seed := range uint64(150) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			b, random := open(t), rand.New(rand.NewPCG(seed, 22))
			moments, builds, images := 3+random.IntN(30), 2+random.IntN(4), 1+random.IntN(4)
			complete, manual, late := random.Float64()*0.3, random.Float64(), random.Float64()
			var all []report
			for step := range 40 {
				r := report{Source: "cd", Observed: start.Add(time.Duration(step*moments/40) * time.Hour)}
				if random.Float64() < late {
					r.Observed = start.Add(time.Duration(random.IntN(moments)) * time.Hour)
				}
				if random.Float64() < manual {
					r.Source = "manual"
				}
				r.Complete = random.Float64() < complete
				size := random.IntN(builds + 1)
				if !r.Complete {
					size = max(size, 1)
					if r.Source == "cd" && random.IntN(3) > 0 {
						r.Action, size = actions[random.IntN(3)], 1
					}
				}
				for _, n := range random.Perm(builds)[:size] {
					m := member{Build: fmt.Sprint("b", n), Image: image(fmt.Sprint(random.IntN(images)))}
					if r.Source == "manual" && random.IntN(2) == 0 {
						m.Image = ""
					}
					if r.Action == "" {
						m.Instances = new(int)
						*m.Instances = random.IntN(3)
					}
					r.Members = append(r.Members, m)
				}
				slices.SortFunc(r.Members, func(a, b member) int { return cmp.Compare(a.Build, b.Build) })
				// An upgrade finds the reports without any facts.
				if random.IntN(20) == 0 {
					b.exec("DELETE FROM deployment_fact")
					b.exec("SELECT record_deployment_facts(ARRAY(SELECT id FROM deployment_report WHERE NOT complete))")
				}
				all = append(all, b.add(r))
				if got, want := b.state(), expected(b, all); got != want {
					t.Fatalf("after report %d %+v\n got %s\nwant %s", step, r, got, want)
				}
			}
		})
	}
}

// A report reads a few rows however long the history of its environment is.
func TestReportCostIsBounded(t *testing.T) {
	open := newBench(t)
	const history = 5000
	for name, test := range map[string]struct{ before, build, image string }{
		"few builds":               {"", "'b'||n%5", "'a'"},
		"a new build each time":    {"", "'b'||n", "'a'"},
		"a new image each time":    {"", "'b1'", "md5(n::text)||md5(n::text)"},
		"after a CD listing":       {"cd", "'b'||n%5", "'a'"},
		"after a manual listing":   {"manual", "'b'||n%5", "'a'"},
		"before a manual listing":  {"later", "'b'||n%5", "'a'"},
		"one build, many removals": {"", "'b1'", "'a'"},
	} {
		t.Run(name, func(t *testing.T) {
			b := open(t)
			listing := func(source string, minute int) {
				b.add(report{Source: source, Complete: true, Observed: start.Add(time.Duration(minute) * time.Minute),
					Members: []member{{Build: "b1", Image: image("a"), Instances: new(int)}}})
			}
			if test.before == "cd" || test.before == "manual" {
				listing(test.before, 0)
			}
			b.exec(fmt.Sprintf(`WITH r AS (INSERT INTO deployment_report(environment_id,source,kind,external_id,action,digest,observed_at,credential_id)
  SELECT $1,'cd','event',n,CASE WHEN n%%7=0 OR $3 AND n>1 THEN 'remove' ELSE 'deploy' END,'x',$2::timestamptz+n*interval '1 minute',(SELECT min(id) FROM integration_credential)
  FROM generate_series(1,%d) n RETURNING id,external_id::int AS n)
 INSERT INTO deployment_member(report_id,build_name,image_digest) SELECT id,%s,'sha256:'||rpad(%s,64,'a') FROM r`, history, test.build, test.image),
				b.environment, start, name == "one build, many removals")
			if test.before == "later" {
				listing("manual", history+1)
			}
			if err := b.Tx.Commit(b.Call); err != nil {
				t.Fatal(err)
			}
			testdb.Exec(t, b.db, "VACUUM ANALYZE")
			b.begin()
			read := func() (rows int) {
				b.scan(&rows, `SELECT sum(pg_stat_get_xact_tuples_returned(o.oid)+pg_stat_get_xact_tuples_fetched(o.oid))::int FROM (
 SELECT unnest(ARRAY['deployment_report','deployment_member','deployment_fact']::regclass[])::oid AS oid
 UNION SELECT indexrelid FROM pg_index WHERE indrelid IN ('deployment_report'::regclass,'deployment_member'::regclass,'deployment_fact'::regclass)) o`)
				return rows
			}
			for _, minute := range []int{history + 2, history / 2, 1} {
				before := read()
				b.add(report{Source: "cd", Action: "deploy", Observed: start.Add(time.Duration(minute) * time.Minute),
					Members: []member{{Build: "b1", Image: image("a")}}})
				if rows := read() - before; rows > 300 {
					t.Errorf("a report at minute %d read %d rows", minute, rows)
				}
			}
		})
	}
}
