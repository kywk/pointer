package report

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestReportFormatters(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"critical", "嚴重"},
		{"high", "重"},
		{"medium", "中"},
		{"low", "輕"},
		{"unscored", "未評分"},
		{"", "未評分"},
	} {
		if got := severityLabel(tc.in); got != tc.want {
			t.Errorf("severityLabel(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	s98 := 9.8
	if got := cvssSummary(&s98, "critical", true, true); got != "CVSS 9.8 · 嚴重 · 立即處理 · KEV（已知遭利用）" {
		t.Errorf("cvssSummary = %q", got)
	}
	if got := cvssSummary(nil, "unscored", false, false); got != "CVSS 未評分" {
		t.Errorf("cvssSummary nil = %q", got)
	}

	now := time.Date(2026, 12, 28, 12, 30, 0, 0, time.UTC)
	if got := codeUsageLabel(nil); got != "尚未分析" {
		t.Errorf("codeUsageLabel(nil) = %q", got)
	}
	if got := codeUsageLabel(&CodeUsageAssessment{Verdict: "not_used"}); !strings.Contains(got, "待人工確認") {
		t.Errorf("codeUsageLabel unreviewed = %q", got)
	}
	if got := codeUsageLabel(&CodeUsageAssessment{Verdict: "not_used", ReviewedAt: &now}); !strings.Contains(got, "人工已確認") {
		t.Errorf("codeUsageLabel reviewed = %q", got)
	}

	if got := failureReasonText("missing_coordinates"); !strings.Contains(got, "缺少原始碼座標") {
		t.Errorf("failureReasonText missing_coordinates = %q", got)
	}
	if got := failureReasonText("agent_not_configured"); !strings.Contains(got, "受控分析代理未啟用") {
		t.Errorf("failureReasonText agent_not_configured = %q", got)
	}
	if got := failureReasonText(""); got != "無法判定" {
		t.Errorf("failureReasonText empty = %q", got)
	}

	if got := formatPathSteps(nil, "無相依路徑"); got != "無相依路徑" {
		t.Errorf("formatPathSteps nil = %q", got)
	}
	if got := formatPathSteps([]Step{}, "fallback"); got != "直接相依" {
		t.Errorf("formatPathSteps empty = %q", got)
	}
	if got := formatPathSteps([]Step{{Name: "app", Version: "1.0"}, {Name: "lib"}}, ""); got != "app 1.0 → lib" {
		t.Errorf("formatPathSteps chain = %q", got)
	}

	exact := "1.2.3"
	from := "1.0.0"
	before := "1.5.0"
	if got := formatSpan(Span{Status: "affected", Exact: &exact}); got != "= 1.2.3" {
		t.Errorf("formatSpan exact = %q", got)
	}
	if got := formatSpan(Span{Status: "affected", From: &from, Before: &before}); got != "affected: >= 1.0.0 < 1.5.0" {
		t.Errorf("formatSpan range = %q", got)
	}
}

func TestPDFTextAndDocumentRendering(t *testing.T) {
	if got := sanitizePDFText("a\r\nb\x01c\U0001F600"); got != "a\nb c?" {
		t.Errorf("sanitizePDFText = %q", got)
	}
	if got := encodeUTF16BEHex("A"); got != "<FEFF0041>" {
		t.Errorf("encodeUTF16BEHex = %q", got)
	}

	lines := wrapPDFText("中文測試文字需要正確換行而不超出寬度限制", 10, 60)
	if len(lines) < 3 {
		t.Errorf("expected CJK wrapping into >=3 lines, got %d: %v", len(lines), lines)
	}

	doc := newPDFDoc()
	doc.h1("Pointer 影響評估報告")
	doc.p("測試段落內容")
	raw, err := doc.bytes()
	if err != nil {
		t.Fatalf("doc.bytes: %v", err)
	}
	if !bytes.HasPrefix(raw, []byte("%PDF-1.4")) {
		t.Fatalf("missing PDF header")
	}
	if !bytes.Contains(raw, []byte("%%EOF")) {
		t.Fatalf("missing PDF EOF")
	}
}

func TestRenderVulnerabilityReportPure(t *testing.T) {
	score := 9.8
	title := "Remote Code Execution | Critical"
	r := VulnerabilityReport{
		GeneratedAt: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
		Vulnerability: ReportVulnerability{
			ID:        1,
			Key:       "CVE-2026-99001",
			Title:     &title,
			Score:     &score,
			Severity:  "critical",
			Immediate: true,
			KEV:       true,
		},
		Stage1: VulnerabilityReportStage1{
			Services: []ReportServiceImpact{
				{
					Service: Named{ID: 7, Name: "付款服務"},
					Project: Named{ID: 1, Name: "金流"},
					Hits: []ReportServiceHit{
						{
							AssessmentID: 10,
							Build:        BuildName{ID: 1, Name: "pay-api", Version: "2.1.0"},
							Verdict:      "confirmed",
							Reason:       "matched",
							Component:    ReportComponent{Name: "openssl", Version: "3.0.1"},
						},
					},
					TotalHits: 1,
				},
			},
		},
	}

	md := string(renderVulnerabilityMarkdown(r))
	if !strings.Contains(md, "CVE-2026-99001") || !strings.Contains(md, "付款服務") || !strings.Contains(md, "立即處理") {
		t.Fatalf("markdown missing expected sections:\n%s", md)
	}
	pdf, err := renderVulnerabilityPDF(r)
	if err != nil {
		t.Fatalf("renderVulnerabilityPDF: %v", err)
	}
	if !bytes.HasPrefix(pdf, []byte("%PDF-1.4")) || len(pdf) < 200 {
		t.Fatalf("invalid PDF output length=%d", len(pdf))
	}
}
