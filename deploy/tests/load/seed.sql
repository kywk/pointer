-- The reference load: 500 people, 100 teams, 1,000 services with one inventory
-- of 5,000 components each, and 500,000 vulnerabilities. Judgements and alerts
-- are left to the worker, which compares every inventory after this script.
\set ON_ERROR_STOP 1
SET synchronous_commit = off;
SET maintenance_work_mem = '256MB';
SET work_mem = '128MB';

INSERT INTO team(name) SELECT '團隊 '||lpad(g::text,3,'0') FROM generate_series(1,100) g;
CREATE TEMP TABLE t AS SELECT id,row_number() OVER (ORDER BY id) AS n FROM team;
INSERT INTO project(name,team_id) SELECT '專案 '||n,id FROM t;
INSERT INTO service(name,project_id,owner_id) SELECT 'service-'||lpad((t.n*10+g)::text,4,'0'),p.id,t.id FROM t JOIN project p ON p.team_id=t.id,generate_series(1,10) g ORDER BY t.n,g;
CREATE TEMP TABLE s AS SELECT id,row_number() OVER (ORDER BY id) AS n FROM service;
-- Accounts sign in with a session that the load script knows. 10 see everything,
-- 60 work in five teams and the others in one.
INSERT INTO account(name,roles,email) SELECT 'load-'||lpad(g::text,3,'0'),CASE WHEN g<=10 THEN '{security_admin}'::text[] ELSE '{}' END,'load-'||g||'@company.example' FROM generate_series(1,500) g;
CREATE TEMP TABLE a AS SELECT id,row_number() OVER (ORDER BY id) AS n FROM account WHERE name LIKE 'load-%';
INSERT INTO membership(account_id,team_id,role) SELECT a.id,t.id,CASE WHEN g=0 AND a.n%5=0 THEN 'team_owner' WHEN a.n%7=0 THEN 'viewer' ELSE 'developer' END
 FROM a CROSS JOIN LATERAL generate_series(0,CASE WHEN a.n<=70 THEN 4 ELSE 0 END) g JOIN t ON t.n=1+(a.n+g*17)%100 WHERE a.n>10;
INSERT INTO web_session(digest,account_id,mfa,expires_at) SELECT sha256(convert_to(:'token'||'-'||n,'UTF8')),id,true,now()+interval '2 days' FROM a;

-- 500,000 vulnerabilities from two sources. 1,800 of them name shared software.
UPDATE source SET enabled=false;
CREATE TEMP TABLE src AS SELECT (SELECT id FROM source WHERE name='NVD') AS nvd,(SELECT id FROM source WHERE name='OSV Maven') AS osv,(SELECT id FROM source WHERE name='CISA KEV') AS kev,(SELECT id FROM source WHERE name='The Hacker News') AS news;
CREATE TEMP TABLE words AS SELECT array_agg(w) AS list FROM unnest(string_to_array(
 'remote attacker crafted request improper validation overflow buffer kernel linux windows server client plugin wordpress apache spring gateway parser memory disclosure injection sql script site cross scripting privilege escalation local user denial service crash heap stack race condition file path traversal upload authentication bypass token session cookie header proxy cache library image decoder network driver router firmware camera mobile android browser engine sandbox escape container registry cluster scheduler database query index backup restore certificate signature verification random entropy key exchange cipher mail message queue worker thread pool',' ')) w;
CREATE TEMP TABLE v AS SELECT g AS n,'CVE-'||(2006+g/25000)||'-'||(100000+g) AS key,
 (hashtextextended('score'||g,0)&1023)::int AS dice,now()-((500000-g)*interval '14 minutes 27 seconds') AS at FROM generate_series(1,500000) g;
ALTER TABLE v ADD score numeric(3,1);
UPDATE v SET score=CASE WHEN dice<90 THEN 9.0+dice%10*0.1 WHEN dice<440 THEN 7.0+dice%20*0.1 WHEN dice<980 THEN 4.0+dice%30*0.1 ELSE 2.0+dice%10*0.1 END;
INSERT INTO vulnerability(key) SELECT key FROM v ORDER BY n;
CREATE TEMP TABLE vid AS SELECT v.*,x.id FROM v JOIN vulnerability x USING (key);
CREATE INDEX ON vid(n); ANALYZE vid;
-- One word in eight is a common one. A document then says linux about as often
-- as in the real sources, which is one time in twenty.
CREATE TEMP TABLE phrase AS SELECT p AS id,string_agg(CASE WHEN h%8=0 THEN (SELECT list[1+(h>>3)%cardinality(list)] FROM words) ELSE 'term'||(h>>3)%20000 END,' ') AS text
 FROM generate_series(0,65535) p,generate_series(1,5) g,LATERAL (SELECT (hashtextextended(p||'-'||g,1)&1048575)::int AS h) x GROUP BY p;
CREATE UNIQUE INDEX ON phrase(id); ANALYZE phrase;
CREATE FUNCTION pg_temp.prose(seed text,count int) RETURNS text LANGUAGE sql AS $$
 SELECT string_agg(text,' ') FROM generate_series(1,count/5) g JOIN phrase ON id=hashtextextended(seed||'/'||g,1)&65535 $$;
CREATE TEMP TABLE doc AS
 SELECT n,id AS vulnerability,(SELECT nvd FROM src) AS source_id,key AS external_id,'vulnerability' AS kind,key||' in product'||n%30000 AS title,pg_temp.prose('n'||n,40) AS body,at,score,
  CASE WHEN n%10<7 THEN 'cpe/vendor'||n%8000||'/product'||n%30000 END AS package,'unaffected' AS otherwise FROM vid
 UNION ALL SELECT n,id,(SELECT osv FROM src),'GHSA-'||lpad(n::text,8,'0'),'vulnerability',pg_temp.prose('t'||n,5),pg_temp.prose('o'||n,60),at,CASE WHEN n%2=0 THEN score END,
  CASE WHEN n>498200 THEN CASE WHEN n%9<2 THEN 'maven/org.load.os/lib'||n%500 WHEN n%9<4 THEN 'maven/org.load.common/lib'||n%4000 ELSE 'maven/org.load.more/lib'||(n*7)%40000 END
   ELSE 'npm/unused-'||n%200000 END,'unaffected' FROM vid WHERE n%10>=4 OR n>498200
 UNION ALL SELECT n,id,(SELECT kev FROM src),key,'kev',key||' known exploited',pg_temp.prose('k'||n,15),at,NULL,NULL,NULL FROM vid WHERE n%330=0
 UNION ALL SELECT 600000+g,CASE WHEN g%3=0 THEN (SELECT id FROM vid WHERE n=500000-g*7) END,(SELECT news FROM src),'https://news.example/'||g,'article',
  CASE WHEN g%12=0 THEN 'Hackers actively exploit zero-day in ' ELSE 'Report on ' END||pg_temp.prose('h'||g,5),pg_temp.prose('a'||g,80),now()-g*interval '50 minutes',NULL,NULL,NULL FROM generate_series(1,5000) g;
INSERT INTO document(source_id,external_id,kind,search) SELECT source_id,external_id,kind,setweight(to_tsvector('english',external_id||' '||title),'A')||to_tsvector('english',body) FROM doc;
CREATE TEMP TABLE linked AS SELECT d.id,doc.* FROM doc JOIN document d ON d.source_id=doc.source_id AND d.external_id=doc.external_id;
INSERT INTO document_revision(document_id,digest,title,body,url,published_at,modified_at,fetched_at,raw)
 SELECT id,sha256(convert_to(external_id,'UTF8')),title,body,'https://public.example/'||external_id,at,at,least(now(),at+interval '1 hour'),CASE WHEN kind='article' THEN convert_to(body,'UTF8') ELSE '{}' END FROM linked;
CREATE TEMP TABLE rev AS SELECT r.id AS revision,l.* FROM linked l JOIN document_revision r ON r.document_id=l.id;
UPDATE document d SET revision_id=r.revision FROM rev r WHERE r.id=d.id;
INSERT INTO document_vulnerability SELECT id,vulnerability FROM rev WHERE vulnerability IS NOT NULL;
INSERT INTO affected_package(revision_id,package_key,name,otherwise,spans)
 SELECT revision,package,regexp_replace(package,'^.*/',''),otherwise,jsonb_build_array(jsonb_build_object('status','affected','from','0','before','1.10.0')) FROM rev WHERE package IS NOT NULL;
INSERT INTO score_revision(revision_id,origin,cvss,vector,base) SELECT revision,'x','3.1','CVSS:3.1/AV:N',score FROM rev WHERE score IS NOT NULL;
UPDATE source SET active_since=now()-interval '30 days',last_success=now(),covered_from=now()-interval '20 years',covered_to=now() WHERE id IN (SELECT unnest(ARRAY[nvd,osv,kev,news]) FROM src);
VACUUM ANALYZE vulnerability,document,document_revision,document_vulnerability,affected_package,score_revision;
SELECT format('SELECT summarize_vulnerabilities(array_agg(id),false) FROM vulnerability WHERE id>%s AND id<=%s',g,g+1000) FROM generate_series(0,(SELECT max(id) FROM vulnerability),1000) g \gexec
VACUUM ANALYZE vulnerability;

SELECT clock_timestamp() AS inventory_start \gset
-- One effective inventory per service: the application, 300 system packages
-- and 4,699 libraries, of which many occur in most services.
INSERT INTO build(service_id,name,version,image_digest) SELECT id,'build-'||n,'1.'||n%40,'sha256:'||encode(sha256(convert_to('i'||n,'UTF8')),'hex') FROM s ORDER BY n;
INSERT INTO sbom_revision(build_id,number,digest,spec_version,raw,created_by,ready_at,components,coverage)
 SELECT b.id,1,sha256(convert_to(b.name,'UTF8')),'1.6','{}',(SELECT min(id) FROM account),now(),5000,
  '[{"category":"base_image","state":"unknown","gaps":[{"code":"not_listed"}]},{"category":"os","state":"listed","gaps":[]},{"category":"direct","state":"listed","gaps":[]},{"category":"indirect","state":"listed","gaps":[]}]' FROM build b ORDER BY b.id;
UPDATE build b SET revision_id=r.id FROM sbom_revision r WHERE r.build_id=b.id;
INSERT INTO software(identity,name) SELECT 'maven/org.load.os/lib'||g,'org.load.os/lib'||g FROM generate_series(0,499) g
 UNION ALL SELECT 'maven/org.load.common/lib'||g,'org.load.common/lib'||g FROM generate_series(0,3999) g
 UNION ALL SELECT 'maven/org.load.more/lib'||g,'org.load.more/lib'||g FROM generate_series(0,39999) g
 UNION ALL SELECT 'maven/org.hit/reach'||g,'org.hit/reach'||g FROM unnest(ARRAY[1,100,1000]) g
 UNION ALL SELECT 'name/application','application';
CREATE TEMP TABLE soft AS SELECT * FROM software; CREATE UNIQUE INDEX ON soft(identity); ANALYZE soft;
CREATE PROCEDURE pg_temp.fill() LANGUAGE plpgsql AS $$
DECLARE x record;
BEGIN
 FOR x IN SELECT s.n,b.revision_id AS revision FROM s JOIN build b ON b.service_id=s.id ORDER BY s.n LOOP
  INSERT INTO component_occurrence(revision_id,category,kind,name,version,purl,identity,package_key,match_version,depth,software_id)
   SELECT x.revision,CASE WHEN m=0 THEN 'subject' WHEN m<=300 THEN 'os' WHEN m<=400 THEN 'direct' ELSE 'indirect' END,'library',f.name,p.version,
    CASE WHEN m>0 THEN 'pkg:'||f.identity||'@'||p.version END,f.identity,CASE WHEN m>0 THEN f.identity END,p.version,CASE WHEN m=0 THEN 0 WHEN m<=400 THEN 1 WHEN m<=1200 THEN 2 WHEN m<=3000 THEN 3 ELSE 4 END,f.id
   FROM (SELECT m,CASE WHEN m=0 THEN 'name/application' WHEN m<=300 THEN 'maven/org.load.os/lib'||(m+x.n*3)%500
      WHEN m=4997 AND x.n=500 THEN 'maven/org.hit/reach1' WHEN m=4998 AND x.n%10=0 THEN 'maven/org.hit/reach100' WHEN m=4999 THEN 'maven/org.hit/reach1000'
      WHEN m<=2300 THEN 'maven/org.load.common/lib'||(m*2+x.n%2)%4000 ELSE 'maven/org.load.more/lib'||(m*13+x.n*101)%40000 END AS identity,
     CASE WHEN m>=4997 THEN '1.0.0' ELSE '1.'||(m*31+x.n*7)%20||'.0' END AS version FROM generate_series(0,4999) m) p JOIN soft f USING (identity) ORDER BY m;
  INSERT INTO dependency_edge(parent_id,child_id)
   WITH c AS MATERIALIZED (SELECT id,id-min(id) OVER () AS m FROM component_occurrence WHERE revision_id=x.revision)
   SELECT DISTINCT p.id,c.id FROM c CROSS JOIN LATERAL (VALUES (CASE WHEN m<=400 THEN 0 WHEN m<=1200 THEN 301+m%100 WHEN m<=3000 THEN 401+m%800 ELSE 1201+m%1800 END),(CASE WHEN m>400 AND m%3=0 THEN 301+(m*7)%100 END)) e(parent)
    JOIN c p ON p.m=e.parent WHERE c.m>0;
  IF x.n%50=0 THEN COMMIT; END IF;
 END LOOP;
END $$;
CALL pg_temp.fill();
SELECT extract(epoch FROM clock_timestamp()-:'inventory_start'::timestamptz) AS inventory_load_seconds;
INSERT INTO environment(service_id,name,production,state,complete_at) SELECT id,'production',true,'confirmed',now() FROM s;
INSERT INTO deployment_report(environment_id,source,kind,external_id,complete,observed_at,digest,account_id,evidence)
 SELECT id,'manual','snapshot','load-'||id,true,now(),'x',(SELECT min(id) FROM account),'x' FROM environment;
INSERT INTO deployment_member(report_id,build_name,instances) SELECT r.id,b.name,5 FROM deployment_report r JOIN environment e ON e.id=r.environment_id JOIN build b ON b.service_id=e.service_id;
INSERT INTO deployed_version(environment_id,build_name,image_digest,instances,status,observed_at,report_id)
 SELECT e.id,b.name,b.image_digest,5,'running',now(),r.id FROM environment e JOIN build b ON b.service_id=e.service_id JOIN deployment_report r ON r.environment_id=e.id;
VACUUM ANALYZE;
INSERT INTO job(kind,service_id,payload) SELECT 'match',service_id,jsonb_build_object('revision',revision_id) FROM build ORDER BY id;
