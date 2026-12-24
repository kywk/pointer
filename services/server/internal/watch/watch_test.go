package watch_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"pointer/server/internal/intelligence"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
	"pointer/server/internal/watch"
)

func body(name string, severity any, terms ...string) map[string]any {
	list := []any{}
	for i := 0; i < len(terms); i += 2 {
		list = append(list, map[string]any{"kind": terms[i], "value": terms[i+1]})
	}
	return map[string]any{"name": name, "severity": severity, "notify": true, "terms": list}
}

func TestTopics(t *testing.T) {
	api := testapi.New(t, testdb.New(t), watch.Register, intelligence.Register)
	reader := api.Account("reader", nil)
	api.Publish(testapi.Document{Source: "nvd", ID: "CVE-2026-0001", Title: "Flaw in Spring Boot actuator", Score: 9.8, Package: "cpe/vmware/spring_boot", Below: "3.5"})
	api.Publish(testapi.Document{Source: "osv", Trust: "B", ID: "CVE-2026-0002", Title: "Path traversal", Score: 5.3, Package: "maven/org.springframework.boot/spring-boot", Below: "3.4"})
	api.Publish(testapi.Document{Source: "osv", Trust: "B", ID: "CVE-2026-0003", Title: "Boot loader bug, no spring involved", Score: 7.5, Package: "npm/@vue/core", Below: "3"})
	api.Publish(testapi.Document{Source: "kev", Kind: "kev", ID: "CVE-2026-0004", Title: "PostgreSQL Injection"})
	api.Publish(testapi.Document{Source: "blog", Trust: "C", Kind: "article", ID: "a1", Title: "Why Spring Boot apps need care"})
	api.Publish(testapi.Document{Source: "blog", Trust: "C", Kind: "article", ID: "a2", Title: "A closer look", CVEs: []string{"CVE-2026-0002", "CVE-2026-0003"}})
	api.Publish(testapi.Document{Source: "blog", Trust: "C", Kind: "article", ID: "a3", Title: "Spring Boot zero-day under attack"})

	testdb.Exec(t, api.DB, `INSERT INTO vulnerability_alias(alias,vulnerability_id) SELECT 'GHSA-aaaa-bbbb-cccc',id FROM vulnerability WHERE key='CVE-2026-0001'`)
	for name, test := range map[string]struct {
		list map[string]any
		want string
	}{
		"product words and spellings":  {body("x", nil, "product", "Spring Boot"), "1 2 | a1 a2 a3"},
		"keyword as a phrase":          {body("x", nil, "keyword", "spring boot"), "1 | a1 a3"},
		"vendor":                       {body("x", nil, "vendor", "VMware"), "1 |"},
		"bare package":                 {body("x", nil, "package", "spring-boot"), "2 | a2"},
		"maven coordinates":            {body("x", nil, "package", "org.springframework.boot:spring-boot"), "2 | a2"},
		"purl":                         {body("x", nil, "package", "pkg:npm/%40vue/core"), "3 | a2"},
		"scoped npm name":              {body("x", nil, "package", "@vue/core"), "3 | a2"},
		"another package":              {body("x", nil, "package", "maven/org.example/spring-boot"), " |"},
		"category":                     {body("x", nil, "category", "database"), "4 |"},
		"number":                       {body("x", nil, "vulnerability", "cve-2026-0003"), "3 | a2"},
		"another name in other case":   {body("x", nil, "vulnerability", "ghsa-AAAA-bbbb-cccc"), "1 |"},
		"unknown number":               {body("x", nil, "vulnerability", "CVE-2026-9999"), " |"},
		"severity alone":               {body("x", "high"), "1 3 4 | a2"},
		"topic and severity":           {body("x", "critical", "product", "Spring Boot"), "1 | a3"},
		"exploited without a score":    {body("x", "critical", "keyword", "postgresql"), "4 |"},
		"several topics match any one": {body("x", nil, "keyword", "postgresql", "vulnerability", "CVE-2026-0003"), "3 4 | a2"},
	} {
		id := reader.Create("watchlists", test.list)
		var numbers, reports []string
		for _, item := range reader.Do("GET", fmt.Sprintf("vulnerabilities?watchlist=%d", id), nil, 200)["items"].([]any) {
			numbers = append(numbers, strings.TrimPrefix(testapi.Get(item, "key"), "CVE-2026-000"))
		}
		for _, item := range reader.Do("GET", fmt.Sprintf("articles?watchlist=%d", id), nil, 200)["items"].([]any) {
			reports = append(reports, strings.TrimPrefix(testapi.Get(item, "url"), "https://blog/"))
		}
		slices.Sort(numbers)
		slices.Sort(reports)
		if got := strings.TrimRight(strings.Join(numbers, " ")+" | "+strings.Join(reports, " "), " "); got != strings.TrimRight(test.want, " ") {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
	for _, wrong := range []map[string]any{body("x", nil), body("", "high"), body("x", "huge"), body("x", nil, "keyword", "the"), body("x", nil, "keyword", " "), body("x", nil, "category", "cooking"),
		body("x", nil, "package", "no such/form"), body("x", nil, "vulnerability", "a b"), body("x", nil, "topic", "x"), {"name": "x", "severity": "high", "terms": []any{}}} {
		reader.Do("POST", "watchlists", wrong, 422)
	}
}

func TestSharing(t *testing.T) {
	api := testapi.New(t, testdb.New(t), watch.Register, intelligence.Register)
	pay, ship := api.Root.Create("teams", map[string]any{"name": "付款組"}), api.Root.Create("teams", map[string]any{"name": "物流組"})
	owner, member, other := api.Member("owner", pay, "team_owner"), api.Member("member", pay, "viewer"), api.Member("other", ship, "team_owner")
	security := api.Account("security", map[string]any{"roles": []string{"security_admin"}})
	own := member.Create("watchlists", body("我的", nil, "product", "Spring Boot"))
	shared := body("付款組關注", nil, "vulnerability", "CVE-2026-0001")
	shared["teamId"] = pay
	member.Do("POST", "watchlists", shared, 403)
	other.Do("POST", "watchlists", shared, 403)
	team := owner.Create("watchlists", shared)
	names := func(c *testapi.Client) (out string) {
		for _, item := range c.Do("GET", "watchlists", nil, 200)["items"].([]any) {
			out += testapi.Get(item, "name") + " " + testapi.Get(item, "canManage") + ";"
		}
		return out
	}
	for who, want := range map[*testapi.Client]string{member: "我的 true;付款組關注 false;", owner: "付款組關注 true;", other: "", security: "", api.Root: ""} {
		if got := names(who); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	path := fmt.Sprintf("watchlists/%d", team)
	change := body("改名", "high", "vulnerability", "CVE-2026-0001", "vulnerability", "cve-2026-0001")
	change["version"] = 1
	for _, c := range []*testapi.Client{other, security} {
		c.Do("GET", path, nil, 404)
		c.Do("PUT", path, change, 404)
		c.Do("DELETE", path, nil, 404)
		c.Do("GET", fmt.Sprintf("articles?watchlist=%d", own), nil, 404)
	}
	member.Do("PUT", path, change, 403)
	member.Do("DELETE", path, nil, 403)
	owner.Do("PUT", path, change, 200)
	owner.Do("PUT", path, change, 409)
	if got := member.Do("GET", path, nil, 200); testapi.Get(got, "name")+testapi.Get(got, "terms.0.value")+testapi.Get(got, "terms.1") != "改名CVE-2026-0001missing" {
		t.Errorf("got %v", got)
	}
	owner.Do("DELETE", path, nil, 200)
	owner.Do("GET", path, nil, 404)
	if got := names(member); got != "我的 true;" {
		t.Errorf("a deleted list stays: %s", got)
	}
	// Following a topic is reading. It leaves no trace in the company data.
	if n := testapi.Value[int](api, "SELECT (SELECT count(*) FROM alert)+(SELECT count(*) FROM assessment)+(SELECT count(*) FROM job)"); n != 0 {
		t.Errorf("%d rows of company data", n)
	}
}
