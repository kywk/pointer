// Package ai has public documents translated, summarized and sorted by an API
// or an agent outside of Pointer. It knows public intelligence and its own
// tables only. What it writes is shown to people and decides nothing.
package ai

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"pointer/server/internal/identity"
	"pointer/server/internal/platform"
)

// Assistant asks the provider that the administrator chose.
type Assistant struct {
	db   *pgxpool.Pool
	auth *identity.Server
	out  *platform.Outbound
	http *http.Client
}

// Models think before they answer, so an answer may begin late.
const patience = 3 * time.Minute

func New(db *pgxpool.Pool, auth *identity.Server) (*Assistant, error) {
	out, err := platform.NewOutbound()
	if err != nil {
		return nil, err
	}
	a := &Assistant{db: db, auth: auth, out: out}
	// The secret goes to the configured host and never follows a redirect.
	a.http = &http.Client{Transport: out.Transport(patience), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return a, nil
}

// UseRootCAs adds a custom certificate pool for outbound AI requests in tests.
func (a *Assistant) UseRootCAs(pool *x509.CertPool) {
	a.http.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool}
}

func (a *Assistant) Register(m *http.ServeMux) {
	route := func(method, path, access string, fn identity.Action) {
		a.auth.Route(m, method, path, access, 32<<10, fn)
	}
	route("GET", "admin/ai", "system", settings)
	route("PUT", "admin/ai", "system", a.change)
	route("POST", "admin/ai/tests", "system", try)
	route("GET", "articles/{id}/digest", "member", articleDigest)
	route("GET", "vulnerabilities/{key}/digest", "member", vulnerabilityDigest)
	route("GET", "digests", "member", days)
	route("GET", "digests/{id}", "member", day)
}

type setting struct {
	Mode         string
	Endpoint     string
	Model        string
	Project      string
	Agent        string
	CredentialID *int64
	DailyLimit   int
}

// generator names what will write, as the reader sees it.
func (s setting) generator() string {
	if s.Mode == "corgi" {
		return s.Agent
	}
	return s.Model
}

// settings also tells how the work goes, without the subject of any digest.
func settings(c *identity.Call) (any, error) {
	var out map[string]any
	err := c.Row(`SELECT jsonb_build_object('version',s.version,'mode',s.mode,'endpoint',s.endpoint,'model',s.model,'project',s.project,'agent',s.agent,'credentialId',s.credential_id,'dailyLimit',s.daily_limit,
 'usage',(SELECT jsonb_build_object('started',count(*) FILTER (WHERE created_at>now()-interval '1 day'),'done',count(*) FILTER (WHERE created_at>now()-interval '1 day' AND state='done'),
   'waiting',count(*) FILTER (WHERE state='waiting'),'failed',count(*) FILTER (WHERE created_at>now()-interval '1 day' AND state='failed' AND error<>'settings_changed'),
   'lastDone',max(finished_at),'lastError',(array_agg(error ORDER BY id DESC) FILTER (WHERE error IS NOT NULL AND state<>'done' AND created_at>=s.changed_at))[1])
  FROM digest WHERE kind<>'test'),
 'test',(SELECT jsonb_build_object('id',id,'state',state,'title',title,'summary',summary,'error',error,'createdAt',created_at,'finishedAt',finished_at) FROM digest WHERE kind='test' ORDER BY id DESC LIMIT 1))
 FROM ai_setting s`).Scan(&out)
	return out, err
}

var (
	modelName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$`)
	// A project or alias becomes one segment of a path.
	segment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

func (a *Assistant) change(c *identity.Call) (any, error) {
	var in struct {
		Version int64
		setting
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	switch in.Mode {
	case "off":
		in.Endpoint, in.Model, in.Project, in.Agent, in.CredentialID = "", "", "", "", nil
	case "openai":
		in.Project, in.Agent = "", ""
		if !modelName.MatchString(in.Model) {
			return nil, identity.Invalid
		}
	case "corgi":
		in.Model = ""
		if !segment.MatchString(in.Project) || !segment.MatchString(in.Agent) || in.CredentialID == nil {
			return nil, identity.Invalid
		}
	default:
		return nil, identity.Invalid
	}
	if in.DailyLimit < 1 || in.DailyLimit > 5000 {
		return nil, identity.Invalid
	}
	if in.Mode != "off" {
		in.Endpoint = strings.TrimRight(in.Endpoint, "/")
		if !a.approved(in.Endpoint) {
			return nil, identity.Problem{Status: 422, Code: "endpoint", Message: "請輸入 HTTPS 位址。內網位址需先由部署設定 SOURCE_INTERNAL_HOSTS 核准。"}
		}
		var usable bool
		err := c.Row("SELECT $1::bigint IS NULL OR EXISTS(SELECT FROM integration_credential WHERE id=$1 AND kind='ai' AND revoked_at IS NULL)", in.CredentialID).Scan(&usable)
		if err != nil {
			return nil, err
		}
		if !usable {
			return nil, identity.Invalid
		}
	}
	tag, err := c.Tx.Exec(c, `UPDATE ai_setting SET version=version+1,mode=$2,endpoint=$3,model=$4,project=$5,agent=$6,credential_id=$7,daily_limit=$8,changed_at=now() WHERE version=$1`,
		in.Version, in.Mode, in.Endpoint, in.Model, in.Project, in.Agent, in.CredentialID, in.DailyLimit)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, identity.Conflict
	}
	// Work that waits for another try belongs to the old settings.
	if _, err = c.Tx.Exec(c, "UPDATE job SET state='failed',error_code=$1,finished_at=now() WHERE kind IN ('ai.digest','ai.surface') AND state='queued'", errChanged.Code); err != nil {
		return nil, err
	}
	return c.Changed("ai.settings", 1)
}

func (a *Assistant) approved(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || len(raw) > 500 {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err != nil || platform.Public(ip) || a.out.Internal(u.Hostname())
}

// try sends a made-up report through the saved settings.
func try(c *identity.Call) (any, error) {
	var mode string
	if err := c.Row("SELECT mode FROM ai_setting FOR UPDATE").Scan(&mode); err != nil {
		return nil, err
	}
	if mode == "off" {
		return nil, identity.Problem{Status: 409, Code: "ai_off", Message: "請先儲存並啟用 AI。"}
	}
	id, err := start(c, c.Tx, subject{kind: "test", basis: []byte{}}, nil)
	if err != nil {
		return nil, err
	}
	return c.Changed("ai.test", id)
}
