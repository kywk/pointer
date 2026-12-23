package testapi

import "time"

// Document is one public advisory, catalog entry or article for tests that need
// intelligence without a download.
type Document struct {
	Source, Trust, Kind, ID, Title, Body string
	CVEs                                 []string
	Score                                float64 // Zero means none.
	Package, Below                       string  // Affected below this version.
	Published                            time.Duration
	Archive                              bool // From the first load of its source.
}

// Publish stores a new revision the way the collector does and returns the
// document. Texts are English, since the collector prepares other scripts.
func (s *Server) Publish(d Document) int64 {
	s.t.Helper()
	if d.Trust == "" {
		d.Trust = "A"
	}
	if d.Kind == "" {
		d.Kind = "vulnerability"
	}
	if d.CVEs == nil && d.Kind != "article" {
		d.CVEs = []string{d.ID}
	}
	tx, err := s.DB.Begin(s.t.Context())
	if err != nil {
		s.t.Fatal(err)
	}
	defer tx.Rollback(s.t.Context())
	var document, revision int64
	err = tx.QueryRow(s.t.Context(), `WITH s AS (INSERT INTO source(name,kind,url,trust,interval_minutes) VALUES($1,'osv','https://'||$1,$2,60) ON CONFLICT (name) DO UPDATE SET trust=excluded.trust RETURNING id),
 d AS (INSERT INTO document(source_id,external_id,kind,search) SELECT id,$4,$3,setweight(to_tsvector('english',$4||' '||$5),'A')||to_tsvector('english',$6) FROM s
  ON CONFLICT (source_id,external_id) DO UPDATE SET search=excluded.search RETURNING id)
 INSERT INTO document_revision(document_id,digest,title,body,url,raw,published_at) SELECT id,sha256(gen_random_uuid()::text::bytea),$5,$6,'https://'||$1||'/'||$4,'{}',now()-$7::interval FROM d RETURNING document_id,id`,
		d.Source, d.Trust, d.Kind, d.ID, d.Title, d.Body, d.Published).Scan(&document, &revision)
	if err != nil {
		s.t.Fatal(err)
	}
	var touched []int64
	err = tx.QueryRow(s.t.Context(), `WITH v AS (INSERT INTO vulnerability(key) SELECT unnest($3::text[]) ON CONFLICT (key) DO UPDATE SET version=vulnerability.version+1 RETURNING id),
 l AS (INSERT INTO document_vulnerability SELECT $1,id FROM v ON CONFLICT DO NOTHING),
 p AS (INSERT INTO affected_package(revision_id,package_key,name,otherwise,spans) SELECT $2,$4,substring($4 FROM '/(.*)'),'unaffected',jsonb_build_array(jsonb_build_object('status','affected','from','0','before',$5::text)) WHERE $4<>''),
 w AS (INSERT INTO score_revision(revision_id,origin,cvss,vector,base) SELECT $2,'x','3.1','x',$6::float8 WHERE $6::float8>0)
 SELECT array_agg(id) FROM v`, document, revision, d.CVEs, d.Package, d.Below, d.Score).Scan(&touched)
	if err != nil {
		s.t.Fatal(err)
	}
	for _, step := range []struct {
		query string
		args  []any
	}{{"UPDATE document SET revision_id=$2 WHERE id=$1", []any{document, revision}},
		{"SELECT summarize_vulnerabilities($1,$2)", []any{touched, !d.Archive}},
		{"INSERT INTO job(kind,payload) SELECT 'match',jsonb_build_object('vulnerabilities',$1::bigint[]) WHERE $2 AND $1::bigint[] IS NOT NULL", []any{touched, d.Kind != "article"}}} {
		if _, err = tx.Exec(s.t.Context(), step.query, step.args...); err != nil {
			s.t.Fatal(err)
		}
	}
	if err = tx.Commit(s.t.Context()); err != nil {
		s.t.Fatal(err)
	}
	return document
}
