package intelligence

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/bundle"
	"pointer/server/internal/identity"
	"pointer/server/internal/platform"
)

// Register adds endpoints for public intelligence. All members may read it,
// including source health. Nothing here refers to a service or an inventory.
func Register(m *http.ServeMux, auth *identity.Server) {
	route := func(method, path, access string, fn identity.Action) { auth.Route(m, method, path, access, 32<<10, fn) }
	route("GET", "sources", "member", sources)
	route("POST", "sources", "system", createSource)
	route("PUT", "sources/{id}", "system", updateSource)
	route("GET", "sources/{id}/runs", "member", runs)
	route("POST", "sources/{id}/sync", "system", requestSync)
	route("POST", "sources/{id}/trust-reviews", "admin", requestTrust)
	route("GET", "trust-reviews", "admin", trustReviews)
	route("PUT", "trust-reviews/{id}", "security", decideTrust)
	route("GET", "documents", "member", documents)
	route("GET", "documents/{id}", "member", document)
	route("GET", "vulnerabilities", "member", vulnerabilities)
	route("GET", "vulnerabilities/{key}", "member", vulnerability)
	route("GET", "articles", "member", articles)
}

// ValidSource tells whether a description names a source that this service can
// read. Redirect hosts are lower case and carry no path.
func ValidSource(s bundle.Source) bool {
	_, ok := approvedURL(s.URL)
	return ok && identity.ValidName(s.Name) && len(s.RedirectHosts) <= 5 && slices.Contains([]string{"cve", "nvd", "kev", "osv", "feed"}, s.Kind) &&
		!slices.ContainsFunc(s.RedirectHosts, func(host string) bool {
			u, ok := approvedURL("https://" + host)
			return !ok || u.Host != host || host != strings.ToLower(host)
		})
}

// SourceState marks a source as overdue when a full interval passed without a
// complete update. Two minutes cover the time that a punctual run itself needs.
// A source that bundles feed is overdue a week after its site was last read.
const SourceState = `SELECT s.*,NOT s.enabled AND s.imported_at IS NOT NULL AS offline,CASE WHEN s.enabled
  THEN coalesce(greatest(s.last_success,s.active_since),'-infinity')<now()-(s.interval_minutes+2)*interval '1 minute'
  ELSE coalesce(s.collected_at<now()-interval '7 days',false) END AS overdue FROM source s`

func sources(c *identity.Call) (any, error) {
	overdue := c.Req.URL.Query().Get("overdue") == "true"
	return c.Page(`SELECT s.id,jsonb_build_object('id',s.id,'name',s.name,'kind',s.kind,'url',s.url,'redirectHosts',s.redirect_hosts,
 'trust',s.trust,'enabled',s.enabled,'intervalMinutes',s.interval_minutes,'version',s.version,'overdue',s.overdue,'offline',s.offline,'importedAt',s.imported_at,'collectedAt',s.collected_at,
 'nextRun',CASE WHEN s.enabled THEN s.next_run END,'lastAttempt',s.last_attempt,'lastSuccess',s.last_success,
 'coveredFrom',s.covered_from,'coveredTo',s.covered_to,'failures',s.failures,
 'progress',CASE WHEN s.position ? 'total' THEN jsonb_build_object('done',s.position->'index','total',s.position->'total') END,'gap',s.position->'gap',
 'lastRun',(SELECT to_jsonb(r) FROM (`+runFields+` WHERE source_id=s.id ORDER BY id DESC LIMIT 1) r),
 'pendingReview',(SELECT id FROM trust_review WHERE source_id=s.id AND state='pending'))
 FROM (`+SourceState+`) s WHERE NOT $1 OR s.overdue`, overdue)
}

const runFields = `SELECT id,state,started_at AS "startedAt",finished_at AS "finishedAt",added,revised,unchanged,rejected,
 rejected_ids AS "rejectedIds",error_code AS "errorCode" FROM fetch_run`

func runs(c *identity.Call) (any, error) {
	return c.Newest("SELECT id FROM fetch_run WHERE source_id=$1", "SELECT to_jsonb(r) FROM ("+runFields+" WHERE id=batch.id) r", c.ID())
}

func createSource(c *identity.Call) (any, error) {
	var in struct {
		Name, Kind, URL string
		RedirectHosts   []string
		IntervalMinutes int
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	hosts := []string{}
	for _, host := range in.RedirectHosts {
		hosts = append(hosts, strings.ToLower(host))
	}
	if !ValidSource(bundle.Source{Name: in.Name, Kind: in.Kind, URL: in.URL, RedirectHosts: hosts}) {
		return nil, identity.Invalid
	}
	address, _ := approvedURL(in.URL)
	var id int64
	// The table default gives every new source trust level C.
	err := c.Row(`INSERT INTO source(name,kind,url,redirect_hosts,interval_minutes,enabled,active_since) VALUES($1,$2,$3,$4,$5,true,now()) RETURNING id`,
		in.Name, in.Kind, address.String(), hosts, in.IntervalMinutes).Scan(&id)
	if err != nil {
		return nil, err
	}
	return c.Changed("source.create", id)
}

// The address is fixed after creation, since its trust level was reviewed for it.
func updateSource(c *identity.Call) (any, error) {
	var in struct {
		Version         int64
		Enabled         *bool
		IntervalMinutes int
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if in.Enabled == nil {
		return nil, identity.Invalid
	}
	tag, err := c.Tx.Exec(c, `UPDATE source SET version=version+1,interval_minutes=$3,enabled=$4,
 active_since=CASE WHEN $4 AND NOT enabled THEN now() ELSE active_since END,
 imported_at=CASE WHEN NOT $4 THEN imported_at END,collected_at=CASE WHEN NOT $4 THEN collected_at END,
 next_run=CASE WHEN $4 AND NOT enabled THEN now() ELSE least(next_run,coalesce(last_attempt,now())+$3::int*interval '1 minute') END
 WHERE id=$1 AND version=$2`, c.ID(), in.Version, in.IntervalMinutes, *in.Enabled)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		if err = c.Row("SELECT id FROM source WHERE id=$1", c.ID()).Scan(new(int64)); err != nil {
			return nil, err
		}
		return nil, identity.Conflict
	}
	return c.Changed("source.update", c.ID())
}

func requestSync(c *identity.Call) (any, error) {
	return c.Once("source.sync", nil, func() (int64, map[string]any, error) {
		id := c.ID()
		var enabled bool
		if err := c.Row("SELECT enabled FROM source WHERE id=$1 FOR UPDATE", id).Scan(&enabled); err != nil {
			return 0, nil, err
		}
		if !enabled {
			return 0, nil, identity.Conflict
		}
		var job int64
		err := c.Row("SELECT id FROM job WHERE source_id=$1 AND kind='source.sync' AND state IN ('queued','running')", id).Scan(&job)
		if errors.Is(err, pgx.ErrNoRows) {
			job, err = platform.Enqueue(c, c.Tx, platform.NewJob{Kind: "source.sync", SourceID: &id})
		}
		if err != nil {
			return 0, nil, err
		}
		return job, map[string]any{}, c.Audit("source.sync", fmt.Sprint(id), "success")
	})
}

func requestTrust(c *identity.Call) (any, error) {
	var in struct{ Level, Reason string }
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	reason := oneLine(in.Reason, 1000)
	var trust string
	if err := c.Row("SELECT trust FROM source WHERE id=$1", c.ID()).Scan(&trust); err != nil {
		return nil, err
	}
	if reason == "" || in.Level == trust {
		return nil, identity.Invalid
	}
	var id int64
	err := c.Row("INSERT INTO trust_review(source_id,level,reason,requested_by) VALUES($1,$2,$3,$4) RETURNING id",
		c.ID(), in.Level, reason, c.AccountID).Scan(&id)
	if err != nil {
		return nil, err
	}
	return c.Changed("source.trust.request", id)
}

func trustReviews(c *identity.Call) (any, error) {
	return c.Newest("SELECT id FROM trust_review WHERE $1='' OR state=$1", `SELECT jsonb_build_object('id',t.id,'sourceId',s.id,'sourceName',s.name,'url',s.url,
 'currentLevel',s.trust,'level',t.level,'reason',t.reason,'state',t.state,'requestedBy',t.requested_by,'requestedAt',t.requested_at,
 'note',t.note,'decidedBy',t.decided_by,'decidedAt',t.decided_at) FROM trust_review t JOIN source s ON s.id=t.source_id WHERE t.id=batch.id`,
		c.Req.URL.Query().Get("state"))
}

func decideTrust(c *identity.Call) (any, error) {
	var in struct {
		Approve *bool
		Note    string
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if in.Approve == nil {
		return nil, identity.Invalid
	}
	var source int64
	var level, state string
	if err := c.Row("SELECT source_id,level,state FROM trust_review WHERE id=$1 FOR UPDATE", c.ID()).Scan(&source, &level, &state); err != nil {
		return nil, err
	}
	if state != "pending" {
		return nil, identity.Conflict
	}
	action, state := "source.trust.reject", "rejected"
	if *in.Approve {
		action, state = "source.trust.approve", "approved"
		if _, err := c.Tx.Exec(c, "UPDATE source SET trust=$2,version=version+1 WHERE id=$1", source, level); err != nil {
			return nil, err
		}
		// Findings based on this source must follow its new standing.
		if _, err := platform.Enqueue(c, c.Tx, platform.NewJob{Kind: "match", Payload: map[string]int64{"source": source}}); err != nil {
			return nil, err
		}
	}
	if _, err := c.Tx.Exec(c, "UPDATE trust_review SET state=$2,note=nullif($3,''),decided_by=$4,decided_at=now() WHERE id=$1",
		c.ID(), state, oneLine(in.Note, 1000), c.AccountID); err != nil {
		return nil, err
	}
	return c.Changed(action, c.ID())
}

func documents(c *identity.Call) (any, error) {
	q := c.Req.URL.Query()
	text := oneLine(q.Get("q"), 200)
	return c.Newest(`SELECT d.id FROM document d WHERE ($1='' OR d.search @@ websearch_to_tsquery('english',$1))
 AND ($2='' OR d.kind=$2) AND ($3='' OR d.source_id::text=$3) AND ($4='' OR d.id IN (SELECT l.document_id
  FROM document_vulnerability l JOIN vulnerability v ON v.id=l.vulnerability_id WHERE v.key=$4))`,
		`SELECT jsonb_build_object('id',d.id,'kind',d.kind,'externalId',d.external_id,'title',r.title,'excerpt',left(r.body,240),'url',r.url,
 'publishedAt',r.published_at,'modifiedAt',r.modified_at,'withdrawn',r.withdrawn,'source',jsonb_build_object('id',s.id,'name',s.name,'trust',s.trust),
 'vulnerabilities',(SELECT coalesce(jsonb_agg(v.key ORDER BY v.key),'[]') FROM document_vulnerability l JOIN vulnerability v ON v.id=l.vulnerability_id WHERE l.document_id=d.id),
 'score',(SELECT max(base) FROM score_revision WHERE revision_id=r.id AND cvss<>'2.0'))
 FROM document d JOIN document_revision r ON r.id=d.revision_id JOIN source s ON s.id=d.source_id WHERE d.id=batch.id`,
		searchTerms(text), q.Get("kind"), q.Get("source"), strings.ToUpper(q.Get("vulnerability")))
}

// Related documents cover the same vulnerability. Those that cite a common
// original advisory, or are cited themselves, repeat one piece of evidence.
func document(c *identity.Call) (any, error) {
	var data json.RawMessage
	err := c.Row(`SELECT jsonb_build_object('id',d.id,'kind',d.kind,'externalId',d.external_id,'title',r.title,'body',r.body,'url',r.url,
 'publishedAt',r.published_at,'modifiedAt',r.modified_at,'withdrawn',r.withdrawn,'origins',r.origins,
 'source',jsonb_build_object('id',s.id,'name',s.name,'trust',s.trust),
 'vulnerabilities',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',v.id,'key',v.key,'aliases',
    (SELECT coalesce(jsonb_agg(alias ORDER BY alias),'[]') FROM vulnerability_alias WHERE vulnerability_id=v.id)) ORDER BY v.key),'[]')
   FROM document_vulnerability l JOIN vulnerability v ON v.id=l.vulnerability_id WHERE l.document_id=d.id),
 'affected',(SELECT coalesce(jsonb_agg(jsonb_build_object('package',package_key,'release',release,'otherwise',otherwise,
    'conditional',conditional,'spans',spans) ORDER BY id),'[]') FROM (SELECT * FROM affected_package WHERE revision_id=r.id ORDER BY id LIMIT 200) a),
 'revisions',(SELECT jsonb_agg(jsonb_build_object('id',h.id,'digest',encode(h.digest,'hex'),'modifiedAt',h.modified_at,'fetchedAt',h.fetched_at,
    'withdrawn',h.withdrawn,'current',h.id=r.id,'scores',(SELECT coalesce(jsonb_agg(jsonb_build_object('base',base,'cvss',cvss,'vector',vector,
      'origin',origin,'package',package_key) ORDER BY base DESC,id),'[]') FROM score_revision WHERE revision_id=h.id)) ORDER BY h.id DESC)
   FROM (SELECT * FROM document_revision WHERE document_id=d.id ORDER BY id DESC LIMIT 50) h),
 'related',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',o.id,'title',o.title,'kind',o.kind,'source',o.name,'trust',o.trust,'url',o.url,
    'sameOrigin',o.origins&&r.origins OR rtrim(o.url,'/')=ANY(r.origins) OR rtrim(r.url,'/')=ANY(o.origins)) ORDER BY o.trust,o.id),'[]')
   FROM (SELECT DISTINCT e.id,e.kind,x.title,x.url,x.origins,p.name,p.trust FROM document_vulnerability l
     JOIN document_vulnerability m USING(vulnerability_id) JOIN document e ON e.id=m.document_id
     JOIN document_revision x ON x.id=e.revision_id JOIN source p ON p.id=e.source_id
     WHERE l.document_id=d.id AND e.id<>d.id LIMIT 100) o))
 FROM document d JOIN document_revision r ON r.id=d.revision_id JOIN source s ON s.id=d.source_id WHERE d.id=$1`, c.ID()).Scan(&data)
	return data, err
}
