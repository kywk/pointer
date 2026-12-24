package retention

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"pointer/server/internal/identity"
	"pointer/server/internal/platform"
)

// Register adds the limits, which belong to the system administrator, and the
// holds of the security team, which name services.
func Register(m *http.ServeMux, auth *identity.Server) {
	auth.Route(m, "GET", "admin/retention", "admin", 0, settings)
	auth.Route(m, "PUT", "admin/retention", "system", 8<<10, change)
	auth.Route(m, "POST", "admin/retention/runs", "system", 1<<10, start)
	auth.Route(m, "GET", "retention-holds", "security", 0, holds)
	auth.Route(m, "POST", "retention-holds", "security", 4<<10, hold)
	auth.Route(m, "DELETE", "retention-holds/{id}", "security", 1<<10, release)
}

func settings(c *identity.Call) (any, error) {
	var out json.RawMessage
	err := c.Row(`SELECT jsonb_build_object('version',version,'inventories',inventories,'articles',articles,'digests',digests,'alerts',alerts,'audit',audit,'notifications',notifications,
 'runs',runs,'nextRun',next_run,'sources',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',id,'name',name,'articles',article_days) ORDER BY id),'[]') FROM source WHERE kind='feed'),
 'last',(SELECT jsonb_build_object('jobId',id,'state',state,'finishedAt',finished_at,'result',result) FROM job WHERE kind='retention.clean' ORDER BY id DESC LIMIT 1)) FROM retention_setting`).Scan(&out)
	return out, err
}

func change(c *identity.Call) (any, error) {
	var in struct {
		Version                                                            int64
		Inventories, Articles, Digests, Alerts, Audit, Notifications, Runs int
		Sources                                                            []struct {
			ID       int64
			Articles *int
		}
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	for _, x := range [][3]int{{in.Inventories, 30}, {in.Articles, 1}, {in.Digests, 30}, {in.Alerts, 90}, {in.Audit, 90}, {in.Notifications, 30}, {in.Runs, 7}} {
		if x[0] < x[1] || x[0] > 36500 {
			return nil, identity.Invalid
		}
	}
	// The link of a report outlives its text.
	if in.Articles > in.Digests {
		return nil, identity.Invalid
	}
	tag, err := c.Tx.Exec(c, `UPDATE retention_setting SET version=version+1,inventories=$2,articles=$3,digests=$4,alerts=$5,audit=$6,notifications=$7,runs=$8 WHERE version=$1`,
		in.Version, in.Inventories, in.Articles, in.Digests, in.Alerts, in.Audit, in.Notifications, in.Runs)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, identity.Conflict
	}
	for _, s := range in.Sources {
		if s.Articles != nil && (*s.Articles < 1 || *s.Articles > in.Digests) {
			return nil, identity.Invalid
		}
		if _, err = c.Tx.Exec(c, "UPDATE source SET article_days=$2 WHERE id=$1 AND kind='feed'", s.ID, s.Articles); err != nil {
			return nil, err
		}
	}
	return c.Changed("retention.change", 1)
}

// start runs the daily removal now, or returns the run that is under way.
func start(c *identity.Call) (any, error) {
	return c.Once("retention.clean", nil, func() (int64, map[string]any, error) {
		var id int64
		err := c.Row("SELECT coalesce(max(id),0) FROM job WHERE kind='retention.clean' AND state IN ('queued','running')").Scan(&id)
		if err == nil && id == 0 {
			id, err = platform.Enqueue(c, c.Tx, platform.NewJob{Kind: "retention.clean"})
		}
		if err != nil {
			return 0, nil, err
		}
		return id, map[string]any{}, c.Audit("retention.clean", "1", "success")
	})
}

func holds(c *identity.Call) (any, error) {
	return c.Newest("SELECT id FROM retention_hold", `SELECT jsonb_build_object('id',h.id,'service',jsonb_build_object('id',s.id,'name',s.name),'build',CASE WHEN b.id IS NOT NULL THEN jsonb_build_object('id',b.id,'name',b.name,'version',b.version) END,
 'reason',h.reason,'createdBy',a.name,'createdAt',h.created_at,'expiresAt',h.expires_at,'releasedAt',h.released_at,'releasedBy',(SELECT name FROM account WHERE id=h.released_by))
 FROM retention_hold h JOIN service s ON s.id=h.service_id LEFT JOIN build b ON b.id=h.build_id JOIN account a ON a.id=h.created_by WHERE h.id=batch.id`)
}

func hold(c *identity.Call) (any, error) {
	var in struct {
		ServiceID int64
		// The name that CI gave the build. Without one, the whole service stays.
		Build, Reason string
		ExpiresAt     *time.Time
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	in.Reason, in.Build = strings.TrimSpace(in.Reason), strings.TrimSpace(in.Build)
	if in.Reason == "" || utf8.RuneCountInString(in.Reason) > 1000 || strings.ContainsRune(in.Reason+in.Build, 0) || in.ExpiresAt != nil && !in.ExpiresAt.After(time.Now()) {
		return nil, identity.Invalid
	}
	// The lock lets a removal that is under way finish first.
	var id int64
	if err := c.Row("SELECT id FROM service WHERE id=$1 FOR UPDATE", in.ServiceID).Scan(&id); err != nil {
		return nil, err
	}
	var build *int64
	if in.Build != "" {
		if err := c.Row("SELECT id FROM build WHERE service_id=$1 AND name=$2", in.ServiceID, in.Build).Scan(&build); err != nil {
			return nil, err
		}
	}
	if err := c.Row("INSERT INTO retention_hold(service_id,build_id,reason,created_by,expires_at) VALUES($1,$2,$3,$4,$5) RETURNING id", in.ServiceID, build, in.Reason, c.AccountID, in.ExpiresAt).Scan(&id); err != nil {
		return nil, err
	}
	return c.Changed("retention.hold", id)
}

func release(c *identity.Call) (any, error) {
	tag, err := c.Tx.Exec(c, "UPDATE retention_hold SET released_at=now(),released_by=$2 WHERE id=$1 AND released_at IS NULL", c.ID(), c.AccountID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, identity.Missing
	}
	return c.Changed("retention.release", c.ID())
}
