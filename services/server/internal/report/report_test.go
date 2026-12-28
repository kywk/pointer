package report_test

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"mime/multipart"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"pointer/server/internal/alerts"
	"pointer/server/internal/deployment"
	"pointer/server/internal/identity"
	"pointer/server/internal/intelligence"
	"pointer/server/internal/inventory"
	"pointer/server/internal/matching"
	"pointer/server/internal/platform"
	"pointer/server/internal/report"
	"pointer/server/internal/testapi"
	"pointer/server/internal/testdb"
)

type harness struct {
	*testing.T
	api                          *testapi.Server
	owner, viewer, other, sec    *testapi.Client
	paySvc, shipSvc, payProj     int64
	hours                        int64
}

func start(t *testing.T) *harness {
	t.Helper()
	db := testdb.New(t)
	api := testapi.New(t, db, func(m *http.ServeMux, auth *identity.Server) {
		inventory.Register(m, auth, 1<<20)
		matching.Register(m, auth)
		deployment.Register(m, auth, []string{"production"})
		alerts.Register(m, auth)
		intelligence.Register(m, auth)
		report.Register(m, auth)
	})
	pay := api.Root.Create("teams", map[string]any{"name": "付款組"})
	ship := api.Root.Create("teams", map[string]any{"name": "物流組"})
	h := &harness{
		T:      t,
		api:    api,
		owner:  api.Member("owner", pay, "team_owner"),
		viewer: api.Member("viewer", pay, "viewer"),
		other:  api.Member("other", ship, "team_owner"),
		sec:    api.Account("security", map[string]any{"roles": []string{"security_admin"}}),
		hours:  -100,
	}
	h.payProj = h.owner.Create("projects", map[string]any{"name": "商城", "teamId": pay})
	shipProj := h.other.Create("projects", map[string]any{"name": "運輸", "teamId": ship})
	h.paySvc = h.owner.Create("services", map[string]any{"name": "付款", "projectId": h.payProj})
	h.shipSvc = h.other.Create("services", map[string]any{"name": "物流", "projectId": shipProj})
	return h
}

func (h *harness) work() {
	h.Helper()
	platform.Drain(h.Context(), h.api.DB, platform.Lane{"sbom.import": inventory.Import, "match": matching.Match})
	if failed := testapi.Value[int](h.api, "SELECT count(*) FROM job WHERE state='failed'"); failed != 0 {
		h.Fatalf("%d jobs failed", failed)
	}
}

func (h *harness) importSBOM(who *testapi.Client, svc int64, name, version string, fields ...string) {
	h.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for i := 0; i < len(fields); i += 2 {
		form.WriteField(fields[i], fields[i+1])
	}
	form.WriteField("buildId", name)
	form.WriteField("version", version)
	part, _ := form.CreateFormFile("file", "bom.json")
	fmt.Fprintf(part, `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
 "metadata":{"component":{"bom-ref":"app","type":"application","name":%q,"version":%q}},
 "components":[{"bom-ref":"web","type":"library","group":"org.example","name":"web","version":"3.0","purl":"pkg:maven/org.example/web@3.0"},
  {"bom-ref":"ledger","type":"library","group":"org.example","name":"ledger","version":%q,"purl":"pkg:maven/org.example/ledger@%s"}],
 "dependencies":[{"ref":"app","dependsOn":["web"]},{"ref":"web","dependsOn":["ledger"]},{"ref":"ledger"}]}`, name, version, version, version)
	form.Close()
	who.Do("POST", fmt.Sprintf("services/%d/sboms", svc),
		testapi.Upload{Type: form.FormDataContentType(), Body: body.Bytes()}, 202, "Idempotency-Key", rand.Text())
	h.work()
}

func (h *harness) deploy(who *testapi.Client, svc int64, builds ...string) {
	h.Helper()
	h.hours++
	members := []any{}
	for _, b := range builds {
		members = append(members, map[string]any{"buildId": b, "count": 3})
	}
	who.Do("POST", fmt.Sprintf("services/%d/deployments/manual", svc), map[string]any{
		"environment": "production",
		"complete":    true,
		"observedAt":  time.Now().Add(time.Duration(h.hours) * time.Hour),
		"evidence":    "合成部署",
		"members":     members,
	}, 200, "Idempotency-Key", rand.Text())
}

func (h *harness) publish(cve, otherwise string, score float64) int64 {
	h.Helper()
	vulnID := testapi.Value[int64](h.api, `WITH s AS (INSERT INTO source(name,kind,url,trust,interval_minutes) VALUES('vendor','osv','https://vendor.example','A',60)
  ON CONFLICT (name) DO UPDATE SET trust='A' RETURNING id),
 d AS (INSERT INTO document(source_id,external_id,kind) SELECT id,$1,'vulnerability' FROM s
  ON CONFLICT (source_id,external_id) DO UPDATE SET kind='vulnerability' RETURNING id),
 r AS (INSERT INTO document_revision(document_id,digest,title,body,url,raw) SELECT id,sha256(gen_random_uuid()::text::bytea),'Ledger | 嚴重漏洞','公開公告指出 JSONParser 存在漏洞','','{}' FROM d RETURNING id),
 p AS (INSERT INTO affected_package(revision_id,package_key,name,otherwise,spans)
  SELECT id,'maven/org.example/ledger','org.example/ledger',$2,jsonb_build_array(jsonb_build_object('status','affected','from','0','before','1.5')) FROM r),
 w AS (INSERT INTO score_revision(revision_id,origin,cvss,vector,base) SELECT id,'vendor','3.1','synthetic',$3::float8 FROM r),
 v AS (INSERT INTO vulnerability(key) VALUES($1) ON CONFLICT (key) DO UPDATE SET version=vulnerability.version+1 RETURNING id),
 l AS (INSERT INTO document_vulnerability SELECT d.id,v.id FROM d,v ON CONFLICT DO NOTHING),
 j AS (INSERT INTO job(kind,payload) SELECT 'match',jsonb_build_object('vulnerabilities',jsonb_build_array(id)) FROM v)
 SELECT v.id FROM v`, cve, otherwise, score)
	testdb.Exec(h.T, h.api.DB, "UPDATE document d SET revision_id=(SELECT max(id) FROM document_revision WHERE document_id=d.id)")
	testdb.Exec(h.T, h.api.DB, "SELECT summarize_vulnerabilities(ARRAY[$1::bigint], true)", vulnID)
	h.work()
	return vulnID
}

func TestVulnerabilityAndAlertReportsJSONMarkdownPDF(t *testing.T) {
	h := start(t)

	vulnID := h.publish("CVE-2026-0001", "unknown", 9.8)
	// Seed vulnerable surface (ready) with citation.
	testdb.Exec(t, h.api.DB, `INSERT INTO vulnerable_surface
 (vulnerability_id,package_key,revision,status,summary,affected_modules,affected_symbols,required_conditions,citations,provider,generator,confidence,basis)
 VALUES($1,'maven/org.example/ledger',1,'ready','受影響為 JSONParser 模組',ARRAY['JSONParser'],ARRAY['parseEntry'],'需啟用預設解析器',
  '[{"documentId":1,"revisionId":1,"number":1,"title":"Vendor | Advisory","url":"https://vendor.example/adv/1","source":"vendor","trust":"A"}]'::jsonb,
  'openai','gpt-5',0.91,'\x01')`, vulnID)

	// Build b14 (confirmed), b16 (unlisted_version -> unknown), b14-not (not_used + reviewed), b14-undet (undetermined).
	sha1 := strings.Repeat("a", 40)
	h.importSBOM(h.owner, h.paySvc, "b14", "1.4", "repoUrl", "https://github.com/org/pay.git", "commitSha", sha1, "branch", "main", "sourceProvider", "github")
	h.importSBOM(h.owner, h.paySvc, "b16", "1.6")
	h.importSBOM(h.owner, h.paySvc, "b14-not", "1.4", "repoUrl", "https://github.com/org/pay.git", "commitSha", strings.Repeat("b", 40))
	h.importSBOM(h.owner, h.paySvc, "b14-undet", "1.4")
	// Shipping build unaffected by pay visibility, plus one hit on ship to verify RBAC isolation.
	h.importSBOM(h.other, h.shipSvc, "s14", "1.4")
	h.deploy(h.owner, h.paySvc, "b14", "b16", "b14-not", "b14-undet")

	assessFor := func(build string) int64 {
		return testapi.Value[int64](h.api, `SELECT a.id FROM assessment a JOIN build b ON b.revision_id=a.revision_id WHERE b.name=$1 AND a.superseded_at IS NULL AND a.vulnerability_id=$2`, build, vulnID)
	}
	buildFor := func(build string) int64 {
		return testapi.Value[int64](h.api, `SELECT id FROM build WHERE name=$1`, build)
	}

	// Seed stage-2 assessments: used (with backticks & pipe in snippet to test MD safety & non-BMP emoji for PDF sanitization),
	// not_used (unreviewed -> "AI 研判，待人工確認"), and undetermined (missing_coordinates).
	evilSnippet := "val x = ```call(a | b)``` 🚀\nreturn x"
	testdb.Exec(t, h.api.DB, `INSERT INTO code_usage_assessment(assessment_id,build_id,vulnerability_id,verdict,confidence,evidence_chain,search_scope)
 VALUES($1,$2,$3,'used',0.95,$4,'src/**')
 ON CONFLICT (assessment_id) WHERE superseded_at IS NULL DO UPDATE
 SET verdict='used',confidence=0.95,evidence_chain=excluded.evidence_chain,search_scope='src/**',failure_reason=''`,
		assessFor("b14"), buildFor("b14"), vulnID,
		fmt.Sprintf(`[{"dependencyPath":[{"id":1,"name":"org.example/web","version":"3.0"}],"callSites":[{"file":"src/Pay|Main.java","line":42,"symbol":"parseEntry","snippet":%q,"kind":"direct_call"}]}]`, evilSnippet))

	testdb.Exec(t, h.api.DB, `INSERT INTO code_usage_assessment(assessment_id,build_id,vulnerability_id,verdict,search_scope)
 VALUES($1,$2,$3,'not_used','src/main/**')
 ON CONFLICT (assessment_id) WHERE superseded_at IS NULL DO UPDATE
 SET verdict='not_used',search_scope='src/main/**',failure_reason=''`,
		assessFor("b14-not"), buildFor("b14-not"), vulnID)

	testdb.Exec(t, h.api.DB, `INSERT INTO code_usage_assessment(assessment_id,build_id,vulnerability_id,verdict,failure_reason)
 VALUES($1,$2,$3,'undetermined','missing_coordinates')
 ON CONFLICT (assessment_id) WHERE superseded_at IS NULL DO UPDATE
 SET verdict='undetermined',failure_reason='missing_coordinates'`,
		assessFor("b14-undet"), buildFor("b14-undet"), vulnID)

	// Invalid format / not found / RBAC isolation.
	h.viewer.Do("GET", "vulnerabilities/CVE-2026-0001/report?format=csv", nil, 422)
	h.viewer.Do("GET", "vulnerabilities/CVE-2026-9999/report", nil, 404)
	payProdAlertID := testapi.Value[int64](h.api, "SELECT id FROM alert WHERE service_id=$1 AND environment_id IS NOT NULL AND closed_at IS NULL", h.paySvc)
	h.other.Do("GET", fmt.Sprintf("alerts/%d/report", payProdAlertID), nil, 404)
	h.viewer.Do("GET", "alerts/999999/report", nil, 404)

	// Visible member with 0 hits on another CVE still gets 200.
	h.publish("CVE-2026-0002", "unaffected", 5.0)
	testdb.Exec(t, h.api.DB, `UPDATE affected_package SET package_key='maven/org.example/notinstalled' WHERE revision_id IN (SELECT d.revision_id FROM document d WHERE d.external_id='CVE-2026-0002')`)
	testdb.Exec(t, h.api.DB, `INSERT INTO job(kind,payload) SELECT 'match',jsonb_build_object('vulnerabilities',jsonb_build_array(id)) FROM vulnerability WHERE key='CVE-2026-0002'`)
	h.work()
	emptyRep := h.viewer.Do("GET", "vulnerabilities/CVE-2026-0002/report", nil, 200)
	if got := testapi.Get(emptyRep, "totalServices"); got != "0" {
		t.Fatalf("empty CVE totalServices=%s, want 0", got)
	}

	// JSON VulnerabilityReport assertions.
	vRep := h.viewer.Do("GET", "vulnerabilities/CVE-2026-0001/report", nil, 200)
	if got := testapi.Get(vRep, "totalServices"); got != "1" {
		t.Fatalf("pay viewer should see 1 service, got %s", got)
	}
	if got := testapi.Get(vRep, "vulnerability.severity"); got != "critical" {
		t.Fatalf("severity=%s, want critical", got)
	}
	if got := testapi.Get(vRep, "stage1.unlistedUnknownBuilds.0.reason"); got != "unlisted_version" {
		t.Fatalf("unlistedUnknownBuilds.0.reason=%s", got)
	}
	if got := testapi.Get(vRep, "stage2.surfaces.items.0.affectedSymbols.0"); got != "parseEntry" {
		t.Fatalf("surfaces affectedSymbols=%s", got)
	}
	if got := testapi.Get(vRep, "stage2.codeUsageEntries.0.codeUsage.evidenceChain.0.callSites.0.file"); got != "src/Pay|Main.java" {
		t.Fatalf("codeUsageEntries file=%s", got)
	}

	// Markdown VulnerabilityReport assertions + escaping/injection checks + headers.
	mdHdr, mdBody := h.viewer.DoRaw("GET", "vulnerabilities/CVE-2026-0001/report?format=markdown", nil, 200)
	mdText := string(mdBody)
	if ct := mdHdr.Get("Content-Type"); !strings.Contains(ct, "text/markdown") {
		t.Fatalf("md Content-Type=%q", ct)
	}
	if cd := mdHdr.Get("Content-Disposition"); cd != `attachment; filename="pointer-CVE-2026-0001-impact-report.md"` {
		t.Fatalf("md Content-Disposition=%q", cd)
	}
	if mdHdr.Get("X-Content-Type-Options") != "nosniff" || mdHdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("security headers missing: %v", mdHdr)
	}
	for _, mustContain := range []string{
		"# 影響評估報告：CVE-2026-0001",
		"## 區塊一：版本與部署影響",
		"## 區塊二：受影響功能面與程式碼使用分析",
		"版本範圍不明（未知）",
		"AI 研判，待人工確認",
		"missing_coordinates",
		"`https://github.com/org/pay.git`",
		"````",
		`Vendor \| Advisory`,
	} {
		if !strings.Contains(mdText, mustContain) {
			t.Errorf("markdown missing %q\n---MD---\n%s", mustContain, mdText)
		}
	}
	if strings.Contains(mdText, "[https://github.com/org/pay.git](https://github.com/org/pay.git)") {
		t.Error("repoUrl must not be rendered as clickable markdown link")
	}

	// PDF VulnerabilityReport assertions.
	pdfHdr, pdfBody := h.viewer.DoRaw("GET", "vulnerabilities/CVE-2026-0001/report?format=pdf", nil, 200)
	if pdfHdr.Get("Content-Type") != "application/pdf" {
		t.Fatalf("pdf Content-Type=%q", pdfHdr.Get("Content-Type"))
	}
	if cd := pdfHdr.Get("Content-Disposition"); cd != `attachment; filename="pointer-CVE-2026-0001-impact-report.pdf"` {
		t.Fatalf("pdf Content-Disposition=%q", cd)
	}
	if !bytes.HasPrefix(pdfBody, []byte("%PDF-1.4\n")) {
		t.Fatal("PDF does not start with %PDF-1.4")
	}
	pdfText := string(pdfBody)
	for _, must := range []string{"/UniCNS-UTF16-H", "/DescendantFonts", "/CIDFontType0", "/FontDescriptor", "/W [ 1 95 500 ]", "xref", "%%EOF", "<FEFF"} {
		if !strings.Contains(pdfText, must) {
			t.Errorf("PDF missing %q", must)
		}
	}
	// Non-BMP emoji replaced by '?' (003F) so no invalid surrogate pairs appear.
	if !strings.Contains(pdfText, "003F") {
		t.Error("expected non-BMP rune sanitized to 003F")
	}

	// AlertReport JSON, Markdown, PDF assertions (including alert_version with NULL assessment_id!).
	testdb.Exec(t, h.api.DB, `UPDATE alert_version SET assessment_id=NULL WHERE alert_id=$1 AND build_id=$2`, payProdAlertID, buildFor("b14-undet"))
	aRep := h.viewer.Do("GET", fmt.Sprintf("alerts/%d/report", payProdAlertID), nil, 200)
	if got := testapi.Get(aRep, "alert.id"); got != fmt.Sprint(payProdAlertID) {
		t.Fatalf("alert.id=%s", got)
	}
	if got := testapi.Get(aRep, "stage1.unlistedUnknownBuilds.0.reason"); got != "unlisted_version" {
		t.Fatalf("alert stage1 unlistedUnknownBuilds=%s", got)
	}

	aMdHdr, aMdBody := h.viewer.DoRaw("GET", fmt.Sprintf("alerts/%d/report?format=markdown", payProdAlertID), nil, 200)
	if cd := aMdHdr.Get("Content-Disposition"); cd != fmt.Sprintf(`attachment; filename="pointer-alert-%d-CVE-2026-0001-report.md"`, payProdAlertID) {
		t.Fatalf("alert md Content-Disposition=%q", cd)
	}
	if !strings.Contains(string(aMdBody), "## 處置狀態與核准歷程") {
		t.Error("alert markdown missing 處置狀態與核准歷程")
	}

	_, aPdfBody := h.viewer.DoRaw("GET", fmt.Sprintf("alerts/%d/report?format=pdf", payProdAlertID), nil, 200)
	if !bytes.HasPrefix(aPdfBody, []byte("%PDF-1.4\n")) || !strings.Contains(string(aPdfBody), "%%EOF") {
		t.Fatal("alert PDF invalid")
	}
}

func TestReportTruncationFilenameAndPDFBounds(t *testing.T) {
	h := start(t)
	// Key with ':' and '/' to exercise Content-Disposition sanitization.
	vulnID := h.publish("openSUSE-SU-2026:0001-1", "unaffected", 8.2)
	teamID := testapi.Value[int64](h.api, "SELECT id FROM team WHERE name='付款組'")

	// Create 52 services under payProj with confirmed hits on CVE/advisory to trigger totalServices=52 and truncated=true.
	for i := 1; i <= 52; i++ {
		svcID := h.owner.Create("services", map[string]any{"name": fmt.Sprintf("svc-%02d", i), "projectId": h.payProj})
		h.importSBOM(h.owner, svcID, fmt.Sprintf("b-%02d", i), "1.4",
			"repoUrl", "https://example.com/"+strings.Repeat("verylongsegment/", 8)+"repo.git",
			"commitSha", strings.Repeat("c", 40))
	}
	_ = teamID
	_ = vulnID

	rep := h.owner.Do("GET", "vulnerabilities/openSUSE-SU-2026:0001-1/report", nil, 200)
	if got := testapi.Get(rep, "totalServices"); got != "52" {
		t.Fatalf("totalServices=%s, want 52", got)
	}
	if got := testapi.Get(rep, "truncated"); got != "true" {
		t.Fatalf("truncated=%s, want true", got)
	}
	// Stage-1 services capped at 50 (index 49 present, index 50 missing).
	if got := testapi.Get(rep, "stage1.services.49.service.name"); got == "missing" {
		t.Fatal("expected 50th service in stage1.services")
	}
	if got := testapi.Get(rep, "stage1.services.50"); got != "missing" {
		t.Fatalf("expected stage1.services capped at 50, got %s", got)
	}

	// Sanitized Content-Disposition replaces ':' with '-'.
	mdHdr, mdBody := h.owner.DoRaw("GET", "vulnerabilities/openSUSE-SU-2026:0001-1/report?format=markdown", nil, 200)
	if cd := mdHdr.Get("Content-Disposition"); cd != `attachment; filename="pointer-openSUSE-SU-2026-0001-1-impact-report.md"` {
		t.Fatalf("sanitized Content-Disposition=%q", cd)
	}
	if !strings.Contains(string(mdBody), "總受影響服務數：52") {
		t.Error("markdown should mention totalServices=52 truncation notice")
	}

	// PDF with 52 services + long URLs must succeed, wrap cleanly, and cap at <= 50 pages.
	_, pdfBody := h.owner.DoRaw("GET", "vulnerabilities/openSUSE-SU-2026:0001-1/report?format=pdf", nil, 200)
	if !bytes.HasPrefix(pdfBody, []byte("%PDF-1.4\n")) || !strings.Contains(string(pdfBody), "%%EOF") {
		t.Fatal("large PDF invalid")
	}
	assertValidPDFStructure(t, pdfBody, 1, 50)
}

func encodeUTF16BEHexForTest(s string) string {
	units := utf16.Encode([]rune(s))
	var b strings.Builder
	b.WriteString("FEFF")
	for _, u := range units {
		fmt.Fprintf(&b, "%04X", u)
	}
	return b.String()
}

func assertValidPDFStructure(t *testing.T, pdf []byte, minPages, maxPages int) int {
	t.Helper()
	text := string(pdf)
	if !bytes.HasPrefix(pdf, []byte("%PDF-1.4\n")) {
		t.Fatal("PDF missing %PDF-1.4 header")
	}
	if !bytes.HasSuffix(pdf, []byte("%%EOF\n")) {
		t.Fatal("PDF missing trailing EOF marker")
	}
	for _, req := range []string{"/Type /Catalog", "/Type /Pages", "/Subtype /Type0", "/BaseFont /MSungStd-Light", "/Encoding /UniCNS-UTF16-H", "/DescendantFonts", "/Subtype /CIDFontType0", "/Type /FontDescriptor", "/W [ 1 95 500 ]"} {
		if !strings.Contains(text, req) {
			t.Errorf("PDF missing required token %q", req)
		}
	}
	countRe := regexp.MustCompile(`/Type /Pages /Kids \[[^\]]+\] /Count (\d+)`)
	cm := countRe.FindStringSubmatch(text)
	if cm == nil {
		t.Fatalf("PDF missing /Pages /Count")
	}
	pages, _ := strconv.Atoi(cm[1])
	if pages < minPages || pages > maxPages {
		t.Fatalf("PDF page count=%d, want [%d, %d]", pages, minPages, maxPages)
	}
	actualPages := strings.Count(text, "/Type /Page /Parent")
	if actualPages != pages {
		t.Fatalf("PDF /Count=%d does not match /Type /Page count=%d", pages, actualPages)
	}

	// Verify startxref & every xref entry byte offset points to its exact "<id> 0 obj\n".
	startRe := regexp.MustCompile(`startxref\n(\d+)\n%%EOF\n$`)
	sm := startRe.FindStringSubmatch(text)
	if sm == nil {
		t.Fatal("PDF missing startxref")
	}
	xrefOff, _ := strconv.Atoi(sm[1])
	if xrefOff <= 0 || xrefOff >= len(pdf) || !bytes.HasPrefix(pdf[xrefOff:], []byte("xref\n")) {
		t.Fatalf("invalid xref offset %d", xrefOff)
	}
	xrefSection := string(pdf[xrefOff:])
	lines := strings.Split(xrefSection, "\n")
	if len(lines) < 3 {
		t.Fatalf("malformed xref section: %q", xrefSection)
	}
	var baseID, totalObjs int
	if _, err := fmt.Sscanf(lines[1], "%d %d", &baseID, &totalObjs); err != nil || baseID != 0 {
		t.Fatalf("invalid xref header %q: %v", lines[1], err)
	}
	if totalObjs != 1+5+pages*2 {
		t.Fatalf("xref totalObjs=%d, want %d", totalObjs, 1+5+pages*2)
	}
	if lines[2] != "0000000000 65535 f " {
		t.Fatalf("xref entry 0 = %q", lines[2])
	}
	for id := 1; id < totalObjs; id++ {
		entry := lines[2+id]
		if len(entry) != 19 || !strings.HasSuffix(entry, " 00000 n ") {
			t.Fatalf("xref entry %d malformed: %q", id, entry)
		}
		off, err := strconv.Atoi(entry[:10])
		if err != nil || off <= 0 || off >= xrefOff {
			t.Fatalf("xref entry %d offset invalid: %q", id, entry)
		}
		wantPrefix := fmt.Sprintf("%d 0 obj\n", id)
		if !bytes.HasPrefix(pdf[off:], []byte(wantPrefix)) {
			t.Fatalf("xref entry %d offset %d does not point to %q", id, off, wantPrefix)
		}
	}

	// Verify all UTF-16BE hex strings in content streams are valid BMP with no control chars (< 0x0020) and respect printable width.
	hexRe := regexp.MustCompile(`BT /F1 ([0-9.]+) Tf [0-9.]+ [0-9.]+ Td <(FEFF[0-9A-F]*)> Tj ET`)
	matches := hexRe.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		t.Fatal("PDF contains no rendered text operations")
	}
	for _, m := range matches {
		fontSize, _ := strconv.ParseFloat(m[1], 64)
		rawHex := m[2]
		if len(rawHex)%4 != 0 {
			t.Fatalf("odd UTF-16BE hex length: %q", rawHex)
		}
		rawBytes, err := hex.DecodeString(rawHex)
		if err != nil {
			t.Fatalf("invalid hex %q: %v", rawHex, err)
		}
		var lineWidth float64
		for i := 2; i < len(rawBytes); i += 2 {
			cu := uint16(rawBytes[i])<<8 | uint16(rawBytes[i+1])
			if cu < 0x0020 {
				t.Fatalf("PDF stream contains unsanitized control char U+%04X", cu)
			}
			if cu >= 0xD800 && cu <= 0xDFFF {
				t.Fatalf("PDF stream contains UTF-16 surrogate code unit U+%04X", cu)
			}
			if cu >= 0x0020 && cu <= 0x007E {
				lineWidth += 0.5 * fontSize
			} else {
				lineWidth += 1.0 * fontSize
			}
		}
		if lineWidth > 499.28+0.01 {
			t.Errorf("PDF line width %.2f exceeds printable width 499.28 (fontSize=%.1f)", lineWidth, fontSize)
		}
	}
	return pages
}

func TestReportBoundarySecurityAnd50PageCap(t *testing.T) {
	h := start(t)

	// Vulnerability with injection payloads in title, description with control chars/emoji, and huge body to exceed 50 PDF pages.
	evilTitle := "Ledger | Pipe\n## Injected Heading\n| col1 | col2 |"
	longURL := "https://advisory.example.com/" + strings.Repeat("unbrokenSegment", 16) + "/advisory"
	longBody := strings.Repeat("長段落說明包含控制字元\x01\x07\x1b\t與非BMP表情🚀以及長網址 "+longURL+"\n\n", 600)
	vulnID := testapi.Value[int64](h.api, `WITH s AS (INSERT INTO source(name,kind,url,trust,interval_minutes) VALUES('vendor','osv','https://vendor.example','A',60)
  ON CONFLICT (name) DO UPDATE SET trust='A' RETURNING id),
 d AS (INSERT INTO document(source_id,external_id,kind) SELECT id,'CVE-2026-8888','vulnerability' FROM s RETURNING id),
 r AS (INSERT INTO document_revision(document_id,digest,title,body,url,raw) SELECT id,sha256('8888'::bytea),$1,$2,$3,'{}' FROM d RETURNING id),
 p AS (INSERT INTO affected_package(revision_id,package_key,name,otherwise,spans)
  SELECT id,'maven/org.example/ledger','org.example/ledger','unaffected',jsonb_build_array(jsonb_build_object('status','affected','from','0','before','1.5')) FROM r),
 w AS (INSERT INTO score_revision(revision_id,origin,cvss,vector,base) SELECT id,'vendor','3.1','synthetic',9.1 FROM r),
 v AS (INSERT INTO vulnerability(key) VALUES('CVE-2026-8888') RETURNING id),
 l AS (INSERT INTO document_vulnerability SELECT d.id,v.id FROM d,v),
 j AS (INSERT INTO job(kind,payload) SELECT 'match',jsonb_build_object('vulnerabilities',jsonb_build_array(id)) FROM v)
 SELECT v.id FROM v`, evilTitle, longBody, longURL)
	testdb.Exec(t, h.api.DB, "UPDATE document d SET revision_id=(SELECT max(id) FROM document_revision WHERE document_id=d.id)")
	testdb.Exec(t, h.api.DB, "SELECT summarize_vulnerabilities(ARRAY[$1::bigint], true)", vulnID)
	h.work()

	// Import builds with ssh:// and git@ repoUrls on paySvc and an invisible build on shipSvc.
	sha1 := strings.Repeat("d", 40)
	h.importSBOM(h.owner, h.paySvc, "ssh-b", "1.4", "repoUrl", "ssh://git@github.com/org/ssh-repo.git", "commitSha", sha1, "branch", "main", "sourceProvider", "github")
	h.importSBOM(h.owner, h.paySvc, "scp-b", "1.4", "repoUrl", "git@gitlab.internal:org/scp-repo.git", "commitSha", strings.Repeat("e", 40))
	h.importSBOM(h.other, h.shipSvc, "ship-b", "1.4", "repoUrl", "https://git.internal/ship/secret.git", "commitSha", strings.Repeat("f", 40))
	h.deploy(h.owner, h.paySvc, "ssh-b")

	sshAssess := testapi.Value[int64](h.api, `SELECT a.id FROM assessment a JOIN build b ON b.revision_id=a.revision_id WHERE b.name='ssh-b' AND a.superseded_at IS NULL AND a.vulnerability_id=$1`, vulnID)
	sshBuild := testapi.Value[int64](h.api, `SELECT id FROM build WHERE name='ssh-b'`)
	ownerID := testapi.Value[int64](h.api, `SELECT id FROM account WHERE name='owner'`)

	evilNote := "Reviewed | safe\n## Injected Review Heading\n[phish](https://evil.test)"
	evilSnippet := "val a = ````danger()````\n# fake"
	testdb.Exec(t, h.api.DB, `INSERT INTO code_usage_assessment
 (assessment_id,build_id,vulnerability_id,verdict,confidence,evidence_chain,search_scope,reviewed_by,reviewed_at,review_conclusion,review_action,review_note)
 VALUES($1,$2,$3,'not_used',0.88,$4,'src/**', $5, now(), 'not_used', 'downgrade', $6)
 ON CONFLICT (assessment_id) WHERE superseded_at IS NULL DO UPDATE
 SET verdict='not_used',confidence=0.88,evidence_chain=excluded.evidence_chain,search_scope='src/**',failure_reason='',
 reviewed_by=excluded.reviewed_by,reviewed_at=excluded.reviewed_at,review_conclusion=excluded.review_conclusion,review_action=excluded.review_action,review_note=excluded.review_note`,
		sshAssess, sshBuild, vulnID,
		fmt.Sprintf(`[{"dependencyPath":[],"callSites":[{"file":"src/App.java","line":10,"symbol":"run","snippet":%q,"kind":"direct_call"}]}]`, evilSnippet),
		ownerID, evilNote)

	alertID := testapi.Value[int64](h.api, "SELECT id FROM alert WHERE service_id=$1 AND environment_id IS NOT NULL AND closed_at IS NULL", h.paySvc)
	testdb.Exec(t, h.api.DB, `INSERT INTO alert_activity(alert_id,action,account_id,note,detail) VALUES($1,'code_usage_downgraded',$2,$3,'{}')`, alertID, ownerID, evilNote)

	// Invalid format values on both endpoints -> 422.
	h.viewer.Do("GET", "vulnerabilities/CVE-2026-8888/report?format=", nil, 422)
	h.viewer.Do("GET", fmt.Sprintf("alerts/%d/report?format=csv", alertID), nil, 422)
	h.viewer.Do("GET", fmt.Sprintf("alerts/%d/report?format=", alertID), nil, 422)

	// RBAC: other team sees ONLY shipSvc (1 service), never paySvc's services or codeUsageEntries.
	otherRep := h.other.Do("GET", "vulnerabilities/CVE-2026-8888/report", nil, 200)
	if got := testapi.Get(otherRep, "totalServices"); got != "1" {
		t.Fatalf("other totalServices=%s, want 1", got)
	}
	if got := testapi.Get(otherRep, "stage1.services.0.service.name"); got != "物流" {
		t.Fatalf("other service=%s, want 物流", got)
	}
	if got := testapi.Get(otherRep, "stage2.codeUsageEntries.1"); got != "missing" {
		t.Fatalf("other should see only 1 codeUsageEntry, got %s", got)
	}

	// Markdown injection checks on VulnerabilityReport & AlertReport.
	_, mdBytes := h.viewer.DoRaw("GET", "vulnerabilities/CVE-2026-8888/report?format=markdown", nil, 200)
	mdText := string(mdBytes)
	if !strings.Contains(mdText, "`ssh://git@github.com/org/ssh-repo.git`") {
		t.Errorf("ssh:// repoUrl should be inline code in markdown")
	}
	if !strings.Contains(mdText, "`git@gitlab.internal:org/scp-repo.git`") {
		t.Errorf("git@ repoUrl should be inline code in markdown")
	}
	if strings.Contains(mdText, "[ssh://git@github.com/org/ssh-repo.git](") || strings.Contains(mdText, "[git@gitlab.internal:org/scp-repo.git](") {
		t.Errorf("repoUrl must not be rendered as clickable markdown link")
	}
	if !strings.Contains(mdText, "`````\n"+evilSnippet+"\n`````") {
		t.Errorf("4-backtick snippet must be fenced with 5 backticks")
	}
	if strings.Contains(mdText, "\n## Injected Heading") {
		t.Errorf("title newline injected raw markdown heading:\n%s", mdText[:min(len(mdText), 400)])
	}
	if strings.Contains(mdText, "\n## Injected Review Heading") {
		t.Errorf("reviewNote newline injected raw markdown heading in stage2")
	}

	_, aMdBytes := h.viewer.DoRaw("GET", fmt.Sprintf("alerts/%d/report?format=markdown", alertID), nil, 200)
	aMdText := string(aMdBytes)
	if strings.Contains(aMdText, "\n## Injected Heading") || strings.Contains(aMdText, "\n## Injected Review Heading") {
		t.Errorf("alert markdown allowed title/reviewNote heading injection")
	}
	if !strings.Contains(aMdText, `Reviewed \| safe ## Injected Review Heading`) {
		t.Errorf("alert activity table should escape pipe and newline in note")
	}

	// PDF 50-page cap + xref offset verification + control char & non-BMP sanitization + wrapping width check.
	_, pdfBytes := h.viewer.DoRaw("GET", "vulnerabilities/CVE-2026-8888/report?format=pdf", nil, 200)
	pages := assertValidPDFStructure(t, pdfBytes, 50, 50)
	if pages != 50 {
		t.Fatalf("expected 50-page cap hit, got %d pages", pages)
	}
	truncHex := encodeUTF16BEHexForTest("...（報告內容超過 50 頁上限，其餘已省略）")
	if !strings.Contains(string(pdfBytes), truncHex) {
		t.Errorf("50-page PDF missing truncation message %q", truncHex)
	}
	if !strings.Contains(string(pdfBytes), "003F") {
		t.Errorf("PDF missing 003F replacement for non-BMP emoji")
	}
}
