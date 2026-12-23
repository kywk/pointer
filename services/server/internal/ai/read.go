package ai

import (
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/identity"
	"pointer/server/internal/intelligence"
)

// item renders one finished digest p with everything it was written from.
const item = `jsonb_build_object('id',p.id,'day',p.day,'title',p.title,'summary',p.summary,'threat',p.threat,'technologies',p.technologies,'points',p.points,
 'generator',jsonb_build_object('mode',p.mode,'name',p.generator),'createdAt',p.finished_at,
 'sources',(SELECT coalesce(jsonb_agg(jsonb_build_object('number',s.number,'documentId',d.id,'kind',d.kind,'title',r.title,'url',r.url,'source',o.name,'trust',o.trust,'publishedAt',r.published_at,
   'withdrawn',latest.withdrawn,'cited',s.cited) ORDER BY s.number),'[]')
  FROM digest_source s JOIN document_revision r ON r.id=s.revision_id JOIN document d ON d.id=r.document_id JOIN document_revision latest ON latest.id=d.revision_id JOIN source o ON o.id=d.source_id WHERE s.digest_id=p.id))`

func articleDigest(c *identity.Call) (any, error) {
	var id int64
	if err := c.Row("SELECT id FROM document WHERE id=$1 AND kind='article'", c.ID()).Scan(&id); err != nil {
		return nil, err
	}
	return show(c, &id, nil)
}

func vulnerabilityDigest(c *identity.Call) (any, error) {
	id, err := intelligence.Find(c, c.Req.PathValue("key"))
	if err != nil {
		return nil, err
	}
	return show(c, nil, &id)
}

// show returns the last finished digest and where the latest attempt stands.
// The repaired versions never come from the text. They follow from reviewed
// advisories by rule, and an empty list means that none is known.
func show(c *identity.Call, document, vulnerability *int64) (any, error) {
	var data json.RawMessage
	err := c.Row(`WITH own AS (SELECT * FROM digest WHERE document_id=$1 OR vulnerability_id=$2),
 topic AS (SELECT vulnerability_id AS id FROM document_vulnerability WHERE document_id=$1 UNION SELECT $2 WHERE $2 IS NOT NULL),
 newest AS (SELECT max(d.revision_id) AS id FROM document d WHERE d.id=$1 OR d.id IN (SELECT document_id FROM document_vulnerability WHERE vulnerability_id=$2)),
 fix AS (SELECT DISTINCT v.key,a.name AS package,a.release,f AS version FROM topic JOIN vulnerability v ON v.id=topic.id JOIN document_vulnerability l ON l.vulnerability_id=v.id JOIN document d ON d.id=l.document_id AND d.kind<>'article'
  JOIN document_revision r ON r.id=d.revision_id AND NOT r.withdrawn JOIN source o ON o.id=d.source_id AND o.trust<>'C' JOIN affected_package a ON a.revision_id=r.id,unnest(fixed_versions(a.otherwise,a.spans)) f)
 SELECT jsonb_build_object('state',coalesce((SELECT state FROM own ORDER BY id DESC LIMIT 1),(SELECT CASE WHEN mode='off' THEN 'off' ELSE 'none' END FROM ai_setting)),
 'outdated',coalesce((SELECT seen<(SELECT id FROM newest) FROM own WHERE state='done' ORDER BY id DESC LIMIT 1),false),
 'digest',(SELECT `+item+` FROM own p WHERE state='done' ORDER BY id DESC LIMIT 1),
 'fixes',(SELECT coalesce(jsonb_agg(x ORDER BY x->>'key',x->>'package',x->>'release'),'[]') FROM (SELECT jsonb_build_object('key',key,'package',package,'release',release,'versions',jsonb_agg(version ORDER BY version)) AS x FROM fix GROUP BY key,package,release ORDER BY key,package,release LIMIT 40) y))`,
		document, vulnerability).Scan(&data)
	return data, err
}

func days(c *identity.Call) (any, error) {
	return c.Newest("SELECT max(id) FROM public_digest WHERE day IS NOT NULL AND finished_at IS NOT NULL GROUP BY day",
		`SELECT jsonb_build_object('id',id,'day',day,'title',title,'summary',summary,'createdAt',finished_at) FROM public_digest WHERE id=batch.id`)
}

func day(c *identity.Call) (any, error) {
	var data json.RawMessage
	err := c.Row("SELECT "+item+" FROM public_digest p WHERE id=$1 AND day IS NOT NULL AND finished_at IS NOT NULL", c.ID()).Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, identity.Missing
	}
	return data, err
}
