package intelligence

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"pointer/server/internal/coordinate"
	"pointer/server/internal/identity"
)

var severities = []string{"", "low", "medium", "high", "critical"}

// VulnerabilityItem renders one vulnerability v for a list. The products are a
// sample of the names that the present documents use.
const VulnerabilityItem = `jsonb_build_object('id',v.id,'key',v.key,'title',v.title,'score',v.score,'kev',v.kev,'confirmed',v.confirmed,'withdrawn',v.withdrawn,
 'publishedAt',v.published_at,'updatedAt',v.updated_at,'notedAt',v.noted_at,
 'products',(SELECT coalesce(jsonb_agg(name ORDER BY name),'[]') FROM (SELECT DISTINCT a.name FROM document_vulnerability l JOIN document d ON d.id=l.document_id AND d.kind<>'article'
   JOIN affected_package a ON a.revision_id=d.revision_id WHERE l.vulnerability_id=v.id ORDER BY a.name LIMIT 4) p),
 'articles',(SELECT count(*) FROM document_vulnerability l JOIN document d ON d.id=l.document_id AND d.kind='article' WHERE l.vulnerability_id=v.id))`

// ArticleItem renders one row n of the article view for a list, with what the
// AI wrote about it if it did.
const ArticleItem = `jsonb_build_object('id',n.id,'title',n.title,'excerpt',left(n.body,240),'url',n.url,'publishedAt',n.published_at,'at',n.at,'withdrawn',n.withdrawn,'unconfirmed',n.unconfirmed,
 'digest',(SELECT jsonb_build_object('title',p.title,'summary',left(p.summary,240)) FROM public_digest p WHERE p.document_id=n.id AND p.finished_at IS NOT NULL ORDER BY p.id DESC LIMIT 1),
 'source',jsonb_build_object('id',n.source_id,'name',n.source,'trust',n.trust),
 'vulnerabilities',(SELECT coalesce(jsonb_agg(jsonb_build_object('key',v.key,'score',v.score,'kev',v.kev,'confirmed',v.confirmed) ORDER BY v.kev DESC,v.score DESC NULLS LAST,v.key),'[]')
   FROM document_vulnerability l JOIN vulnerability v ON v.id=l.vulnerability_id WHERE l.document_id=n.id))`

// followed reads the watchlist filter. Lists of other people do not exist here.
func followed(c *identity.Call) (string, error) {
	list := c.Req.URL.Query().Get("watchlist")
	if list == "" {
		return "", nil
	}
	return list, c.Row("SELECT id::text FROM visible_watchlists($1) WHERE id::text=$2", c.AccountID, list).Scan(&list)
}

func vulnerabilities(c *identity.Call) (any, error) {
	q := c.Req.URL.Query()
	text, severity := oneLine(q.Get("q"), 200), q.Get("severity")
	list, err := followed(c)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(severities, severity) {
		return nil, identity.Invalid
	}
	// Each filter is added only when used, so that the plain list stays an
	// index scan. A complete number asks for that vulnerability alone.
	query, args := "SELECT v.id,v.noted_at FROM vulnerability v WHERE v.noted_at IS NOT NULL", []any{}
	switch {
	case isCVE(text):
		args = append(args, Names(text))
		query += " AND v.id IN (SELECT id FROM vulnerability WHERE key=ANY($1) UNION SELECT vulnerability_id FROM vulnerability_alias WHERE alias=ANY($1))"
	case text != "":
		// Many advisories name the product only among the affected packages.
		key, _ := coordinate.Typed(text)
		args = append(args, Names(text), searchTerms(text), key, coordinate.Spellings(text))
		query += ` AND v.id IN (SELECT id FROM vulnerability WHERE key=ANY($1) UNION SELECT vulnerability_id FROM vulnerability_alias WHERE alias=ANY($1)
  UNION SELECT l.vulnerability_id FROM document d JOIN document_vulnerability l ON l.document_id=d.id WHERE d.kind<>'article' AND d.search @@ websearch_to_tsquery('english',$2)
  UNION SELECT l.vulnerability_id FROM affected_package a JOIN document d ON d.revision_id=a.revision_id JOIN document_vulnerability l ON l.document_id=d.id
   WHERE a.package_key=$3 OR lower(substring(a.package_key FROM '[^/]+$'))=ANY($4))`
	}
	if severity != "" {
		query += " AND v.score>=severity_floor('" + severity + "')"
	}
	if q.Get("kev") == "true" {
		query += " AND v.kev"
	}
	if major := q.Get("major"); major != "" {
		if major != "true" {
			return nil, identity.Invalid
		}
		query += " AND v.major_at IS NOT NULL AND NOT v.withdrawn"
	}
	if list != "" {
		query += " AND v.id IN (SELECT id FROM watched_vulnerabilities(" + list + "))"
	}
	return c.Latest(query, "SELECT "+VulnerabilityItem+" FROM vulnerability v WHERE v.id=batch.id", args...)
}

func articles(c *identity.Call) (any, error) {
	q := c.Req.URL.Query()
	list, err := followed(c)
	if err != nil {
		return nil, err
	}
	query, args := "SELECT n.id,n.at FROM article n WHERE true", []any{}
	if text := searchTerms(oneLine(q.Get("q"), 200)); text != "" {
		args = append(args, text)
		query += " AND n.search @@ websearch_to_tsquery('english',$1)"
	}
	if q.Get("source") != "" {
		args = append(args, q.Get("source"))
		query += fmt.Sprintf(" AND n.source_id::text=$%d", len(args))
	}
	if q.Get("unconfirmed") != "" {
		query += " AND n.unconfirmed"
	}
	if list != "" {
		query += " AND n.id IN (SELECT id FROM watched_articles(" + list + "))"
	}
	return c.Latest(query, "SELECT "+ArticleItem+" FROM article n WHERE n.id=batch.id", args...)
}

// vulnerability shows the public side of one vulnerability by its number or by
// another name of it. Everybody gets the same answer. What it means inside the
// company comes from the alerts and assessments, which check the reader.
func vulnerability(c *identity.Call) (any, error) {
	id, err := Find(c, c.Req.PathValue("key"))
	if err != nil {
		return nil, err
	}
	var data json.RawMessage
	err = c.Row(`WITH v AS (SELECT * FROM vulnerability WHERE id=$1),
 part AS (SELECT d.id,d.kind,d.external_id,r.id AS revision,r.title,r.body,r.url,r.published_at,r.modified_at,r.withdrawn,r.origins,r.raw,s.name AS source,s.trust,
   (SELECT coalesce(jsonb_agg(jsonb_build_object('base',base,'cvss',cvss,'vector',vector,'origin',origin,'package',package_key) ORDER BY base DESC,id),'[]') FROM score_revision WHERE revision_id=r.id) AS scores
  FROM v JOIN document_vulnerability l ON l.vulnerability_id=v.id JOIN document d ON d.id=l.document_id JOIN document_revision r ON r.id=d.revision_id JOIN source s ON s.id=d.source_id
  WHERE d.kind<>'article' ORDER BY s.trust,d.id LIMIT 100),
 lead AS (SELECT * FROM part WHERE body<>'' AND kind='vulnerability' ORDER BY withdrawn,trust='C',external_id<>(SELECT key FROM v),id LIMIT 1)
 SELECT `+VulnerabilityItem+`||jsonb_build_object(
 'aliases',(SELECT coalesce(jsonb_agg(alias ORDER BY alias),'[]') FROM vulnerability_alias WHERE vulnerability_id=v.id),
 'description',(SELECT jsonb_build_object('text',body,'documentId',id,'source',source) FROM lead),
 'exploitation',(SELECT jsonb_build_object('documentId',id,'listedAt',published_at,'action',nullif(convert_from(raw,'UTF8')::jsonb->>'requiredAction',''),'dueDate',nullif(convert_from(raw,'UTF8')::jsonb->>'dueDate',''))
   FROM part WHERE kind='kev' AND NOT withdrawn AND trust<>'C' LIMIT 1),
 'affected',(SELECT coalesce(jsonb_agg(item ORDER BY place),'[]') FROM (SELECT a.package_key||' '||a.release||' '||p.trust||' '||lpad(a.id::text,20,'0') AS place,
   jsonb_build_object('package',a.package_key,'release',a.release,'otherwise',a.otherwise,'conditional',a.conditional,'spans',a.spans,'documentId',p.id,'source',p.source,'trust',p.trust,
    'fixed',to_jsonb(fixed_versions(a.otherwise,a.spans))) AS item
   FROM part p JOIN affected_package a ON a.revision_id=p.revision WHERE NOT p.withdrawn ORDER BY 1 LIMIT 300) x),
 'documents',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',id,'kind',kind,'title',title,'url',url,'source',source,'trust',trust,'publishedAt',published_at,'modifiedAt',modified_at,'withdrawn',withdrawn,'origins',origins,'scores',scores) ORDER BY trust,id),'[]') FROM part),
 'history',(SELECT coalesce(jsonb_agg(jsonb_build_object('documentId',id,'source',source,'modifiedAt',modified_at,'fetchedAt',fetched_at,'withdrawn',withdrawn,'score',score,'current',current) ORDER BY revision DESC),'[]')
   FROM (SELECT p.id,p.source,h.id AS revision,h.modified_at,h.fetched_at,h.withdrawn,h.id=p.revision AS current,(SELECT max(base) FROM score_revision WHERE revision_id=h.id AND cvss<>'2.0') AS score
     FROM part p JOIN document_revision h ON h.document_id=p.id ORDER BY h.id DESC LIMIT 50) x),
 'news',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',id,'title',title,'source',source,'trust',trust,'publishedAt',published_at,'unconfirmed',unconfirmed) ORDER BY at DESC,id DESC),'[]')
   FROM (SELECT n.* FROM article n WHERE n.id IN (SELECT document_id FROM document_vulnerability WHERE vulnerability_id=v.id) ORDER BY n.at DESC,n.id DESC LIMIT 50) n))
 FROM v`, id).Scan(&data)
	return data, err
}

// Names are the spellings under which a number or another name of a
// vulnerability is looked up, so that the letter case of the input does not
// matter and the index of the exact spelling still serves.
func Names(name string) []string { return []string{name, Canonical(name)} }

// Canonical writes a name as its database does.
func Canonical(name string) string {
	upper := strings.ToUpper(name)
	for _, prefix := range []string{"GHSA-", "CGA-", "BIT-"} {
		if rest, ok := strings.CutPrefix(upper, prefix); ok {
			return prefix + strings.ToLower(rest)
		}
	}
	if rest, ok := strings.CutPrefix(upper, "OPENSUSE-"); ok {
		return "openSUSE-" + rest
	}
	return upper
}

// Find resolves the number of a vulnerability or another name of it.
func Find(c *identity.Call, key string) (id int64, err error) {
	return id, c.Row(`SELECT id FROM vulnerability WHERE merged_into IS NULL
 AND (key=ANY($1) OR id=ANY(ARRAY(SELECT vulnerability_id FROM vulnerability_alias WHERE alias=ANY($1))))
 ORDER BY key=ANY($1) DESC LIMIT 1`, Names(key)).Scan(&id)
}
