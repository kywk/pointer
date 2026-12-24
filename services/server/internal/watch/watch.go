// Package watch keeps the topics that people and teams follow. They select
// public intelligence only. No list changes an assessment or opens an alert.
package watch

import (
	"net/http"
	"regexp"
	"slices"
	"strings"

	"pointer/server/internal/coordinate"
	"pointer/server/internal/identity"
	"pointer/server/internal/intelligence"
)

func Register(m *http.ServeMux, auth *identity.Server) {
	route := func(method, path string, fn identity.Action) { auth.Route(m, method, path, "member", 32<<10, fn) }
	route("GET", "watchlists", list)
	route("POST", "watchlists", create)
	route("GET", "watchlists/{id}", detail)
	route("PUT", "watchlists/{id}", change)
	route("DELETE", "watchlists/{id}", remove)
}

// categories are fixed searches for common technologies.
var categories = map[string]string{
	"operating_system": `"linux kernel" OR windows OR macos OR android OR "enterprise linux" OR ubuntu OR debian`,
	"network":          `firewall OR router OR vpn OR fortios OR cisco OR "pan os" OR ivanti OR "big ip" OR 防火牆 OR 路由器`,
	"web":              `"web framework" OR spring OR struts OR django OR rails OR laravel OR "next.js" OR "asp.net" OR wordpress`,
	"runtime":          `java OR openjdk OR "node.js" OR python OR php OR golang OR dotnet OR "net framework" OR "net core"`,
	"database":         `postgresql OR mysql OR mariadb OR "sql server" OR "oracle database" OR mongodb OR redis OR elasticsearch OR 資料庫`,
	"cloud":            `docker OR kubernetes OR containerd OR runc OR openshift OR vmware OR azure OR "amazon web services" OR 容器`,
	"browser":          `chrome OR chromium OR firefox OR safari OR webkit OR "microsoft edge" OR 瀏覽器`,
	"identity":         `"single sign on" OR saml OR oauth OR "active directory" OR keycloak OR okta OR ldap`,
	"collaboration":    `"exchange server" OR outlook OR sharepoint OR zimbra OR confluence OR jira`,
	"supply_chain":     `"supply chain" OR "malicious package" OR typosquatting OR 供應鏈`,
}

type term struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	// How to find it: words of a text, or spellings within package keys.
	text     string
	together bool
	names    []string
}

type input struct {
	Name     string
	TeamID   *int64
	Severity *string
	Notify   *bool
	Terms    []term
	Version  int64
}

var name = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$`)

// prepare cleans one term and derives how the database looks for it.
func (t *term) prepare() bool {
	t.Value = strings.Join(strings.Fields(t.Value), " ")
	if t.Value == "" || len(t.Value) > 200 || strings.ContainsRune(t.Value, 0) {
		return false
	}
	switch t.Kind {
	case "product", "vendor":
		t.names = coordinate.Spellings(t.Value)
		t.text, t.together = intelligence.Phrase(t.Value)
	case "keyword":
		t.text, t.together = intelligence.Phrase(t.Value)
	case "category":
		words, ok := categories[t.Value]
		if !ok {
			return false
		}
		parts := strings.Split(words, " OR ")
		for i, part := range parts {
			if terms, together := intelligence.Phrase(part); !together {
				parts[i] = terms
			}
		}
		t.text = strings.Join(parts, " OR ")
	case "vulnerability":
		// The stored lists compare names exactly.
		t.Value = intelligence.Canonical(t.Value)
		return name.MatchString(t.Value)
	case "package":
		key, ok := coordinate.Typed(t.Value)
		if t.Value = key; !strings.Contains(key, "/") {
			t.names = []string{strings.ToLower(key)}
		}
		return ok
	default:
		return false
	}
	return true
}

func (in *input) valid() bool {
	if !identity.ValidName(in.Name) || in.Notify == nil || len(in.Terms) > 30 || len(in.Terms) == 0 && in.Severity == nil {
		return false
	}
	for i := range in.Terms {
		if !in.Terms[i].prepare() {
			return false
		}
	}
	same := func(a, b term) int { return strings.Compare(a.Kind+a.Value, b.Kind+b.Value) }
	slices.SortFunc(in.Terms, same)
	in.Terms = slices.CompactFunc(in.Terms, func(a, b term) bool { return same(a, b) == 0 })
	return true
}

const item = `SELECT w.id,jsonb_build_object('id',w.id,'name',w.name,'team',CASE WHEN t.id IS NOT NULL THEN jsonb_build_object('id',t.id,'name',t.name) END,
 'severity',w.severity,'notify',w.notify,'version',w.version,'canManage',x.can_manage,'createdAt',w.created_at,
 'createdBy',jsonb_build_object('id',a.id,'name',a.name),
 'terms',(SELECT coalesce(jsonb_agg(jsonb_build_object('kind',kind,'value',value) ORDER BY kind,value),'[]') FROM watch_term WHERE watchlist_id=w.id))
 FROM visible_watchlists($1) x JOIN watchlist w ON w.id=x.id JOIN account a ON a.id=w.created_by LEFT JOIN team t ON t.id=w.team_id`

func list(c *identity.Call) (any, error) { return c.Page(item, c.AccountID) }

func detail(c *identity.Call) (any, error) {
	var out map[string]any
	err := c.Row(item+" WHERE w.id=$2", c.AccountID, c.ID()).Scan(new(int64), &out)
	return out, err
}

// A team list belongs to its members, so only an owner of the team changes it.
func create(c *identity.Call) (any, error) {
	var in input
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if !in.valid() || in.Version != 0 {
		return nil, identity.Invalid
	}
	account := &c.AccountID
	if in.TeamID != nil {
		account = nil
		var owns bool
		if err := c.Row("SELECT EXISTS(SELECT FROM membership m JOIN team t ON t.id=m.team_id WHERE m.account_id=$1 AND m.team_id=$2 AND m.role='team_owner' AND t.disabled_at IS NULL)", c.AccountID, in.TeamID).Scan(&owns); err != nil {
			return nil, err
		}
		if !owns {
			return nil, identity.Forbidden
		}
	}
	var count int
	if err := c.Row("SELECT count(*) FROM watchlist WHERE deleted_at IS NULL AND (account_id=$1 OR team_id=$2)", account, in.TeamID).Scan(&count); err != nil {
		return nil, err
	}
	if count >= 50 {
		return nil, identity.Problem{Status: 422, Code: "too_many", Message: "關注清單已達 50 份，請先刪除不再需要的清單。"}
	}
	var id int64
	if err := c.Row("INSERT INTO watchlist(name,account_id,team_id,severity,notify,created_by) VALUES($1,$2,$3,$4,$5,$6) RETURNING id",
		in.Name, account, in.TeamID, in.Severity, in.Notify, c.AccountID).Scan(&id); err != nil {
		return nil, err
	}
	if err := save(c, id, in.Terms); err != nil {
		return nil, err
	}
	return c.Changed("watchlist.create", id)
}

func save(c *identity.Call, id int64, terms []term) error {
	if _, err := c.Tx.Exec(c, "DELETE FROM watch_term WHERE watchlist_id=$1", id); err != nil {
		return err
	}
	for _, t := range terms {
		var words *int
		if err := c.Row(`INSERT INTO watch_term(watchlist_id,kind,value,names,query) VALUES($1,$2,$3,coalesce($4::text[],'{}'),
 CASE WHEN $5='' THEN NULL WHEN $6 THEN phraseto_tsquery('english',$5) ELSE websearch_to_tsquery('english',$5) END) RETURNING numnode(query)`,
			id, t.Kind, t.Value, t.names, t.text, t.together).Scan(&words); err != nil {
			return err
		}
		if words != nil && *words == 0 && len(t.names) == 0 {
			return identity.Problem{Status: 422, Code: "too_common", Message: "「" + t.Value + "」只含過於常見的字，請換一個關鍵字。"}
		}
	}
	return nil
}

// manage finds a list that the caller may change.
func manage(c *identity.Call) error {
	var allowed bool
	if err := c.Row("SELECT can_manage FROM visible_watchlists($1) WHERE id=$2", c.AccountID, c.ID()).Scan(&allowed); err != nil {
		return err
	}
	if !allowed {
		return identity.Forbidden
	}
	return nil
}

func change(c *identity.Call) (any, error) {
	var in input
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	if err := manage(c); err != nil {
		return nil, err
	}
	if !in.valid() || in.TeamID != nil {
		return nil, identity.Invalid
	}
	var old []term
	if err := c.Row(`SELECT coalesce(jsonb_agg(jsonb_build_object('kind',kind,'value',value)),'[]') FROM watch_term WHERE watchlist_id=$1`, c.ID()).Scan(&old); err != nil {
		return nil, err
	}
	same := len(old) == len(in.Terms)
	for _, t := range old {
		same = same && slices.ContainsFunc(in.Terms, func(n term) bool { return n.Kind == t.Kind && n.Value == t.Value })
	}
	// Other topics make old documents match, which is no news. A new name for
	// the list must not swallow what arrived since the last check.
	tag, err := c.Tx.Exec(c, `UPDATE watchlist SET version=version+1,name=$3,severity=$4,notify=$5,
 starts_at=CASE WHEN $6 AND severity IS NOT DISTINCT FROM $4 AND notify=$5 THEN starts_at ELSE now() END WHERE id=$1 AND version=$2`,
		c.ID(), in.Version, in.Name, in.Severity, in.Notify, same)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, identity.Conflict
	}
	if !same {
		if err = save(c, c.ID(), in.Terms); err != nil {
			return nil, err
		}
	}
	return c.Changed("watchlist.update", c.ID())
}

func remove(c *identity.Call) (any, error) {
	if err := manage(c); err != nil {
		return nil, err
	}
	if _, err := c.Tx.Exec(c, "UPDATE watchlist SET deleted_at=now(),version=version+1 WHERE id=$1", c.ID()); err != nil {
		return nil, err
	}
	return c.Changed("watchlist.delete", c.ID())
}
