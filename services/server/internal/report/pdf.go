package report

import (
	"bytes"
	"fmt"
	"strings"
)

const (
	pdfPageWidth     = 595.28
	pdfPageHeight    = 841.89
	pdfLeftMargin    = 48.0
	pdfRightMargin   = 48.0
	pdfTopMargin     = 48.0
	pdfBottomMargin  = 48.0
	pdfPrintableW    = pdfPageWidth - pdfLeftMargin - pdfRightMargin // 499.28 pt
	pdfMaxPages      = 50
	pdfTruncationMsg = "...（報告內容超過 50 頁上限，其餘已省略）"
)

type pdfLine struct {
	text     string
	fontSize float64
	leading  float64
}

type pdfDoc struct {
	pages     [][]pdfLine
	curY      float64
	truncated bool
}

func newPDFDoc() *pdfDoc {
	return &pdfDoc{
		pages: [][]pdfLine{{}},
		curY:  pdfPageHeight - pdfTopMargin,
	}
}

func sanitizePDFText(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteByte('\n')
		case r < 0x20:
			b.WriteByte(' ')
		case r > 0xFFFF:
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func encodeUTF16BEHex(line string) string {
	var b strings.Builder
	b.Grow(6 + len(line)*4)
	b.WriteString("<FEFF")
	for _, r := range line {
		if r < 0x20 {
			r = ' '
		} else if r > 0xFFFF {
			r = '?'
		}
		fmt.Fprintf(&b, "%04X", uint16(r))
	}
	b.WriteByte('>')
	return b.String()
}

func pdfRuneWidth(r rune, fontSize float64) float64 {
	if r >= 0x20 && r <= 0x7E {
		return 0.5 * fontSize
	}
	return 1.0 * fontSize
}

func wrapPDFText(s string, fontSize, maxWidth float64) []string {
	clean := sanitizePDFText(s)
	paragraphs := strings.Split(clean, "\n")
	var lines []string
	for _, para := range paragraphs {
		if para == "" {
			lines = append(lines, "")
			continue
		}
		runes := []rune(para)
		start := 0
		for start < len(runes) {
			w := 0.0
			end := start
			lastSpace := -1
			for end < len(runes) {
				rw := pdfRuneWidth(runes[end], fontSize)
				if w+rw > maxWidth && end > start {
					break
				}
				if runes[end] == ' ' {
					lastSpace = end
				}
				w += rw
				end++
			}
			if end < len(runes) && lastSpace > start && (end-lastSpace) <= (end-start)/5 {
				lines = append(lines, string(runes[start:lastSpace]))
				start = lastSpace + 1
				continue
			}
			lines = append(lines, string(runes[start:end]))
			start = end
		}
	}
	return lines
}

func (d *pdfDoc) addWrapped(text string, fontSize, leading float64) {
	if d.truncated {
		return
	}
	for _, line := range wrapPDFText(text, fontSize, pdfPrintableW) {
		if d.curY-leading < pdfBottomMargin+16 {
			if len(d.pages) >= pdfMaxPages {
				d.truncated = true
				last := &d.pages[len(d.pages)-1]
				if len(*last) > 0 {
					(*last)[len(*last)-1] = pdfLine{text: pdfTruncationMsg, fontSize: 10, leading: 14}
				} else {
					*last = append(*last, pdfLine{text: pdfTruncationMsg, fontSize: 10, leading: 14})
				}
				return
			}
			d.pages = append(d.pages, nil)
			d.curY = pdfPageHeight - pdfTopMargin
		}
		last := &d.pages[len(d.pages)-1]
		*last = append(*last, pdfLine{text: line, fontSize: fontSize, leading: leading})
		d.curY -= leading
	}
}

func (d *pdfDoc) h1(s string)    { d.addWrapped(s, 15, 22); d.blank(4) }
func (d *pdfDoc) h2(s string)    { d.blank(6); d.addWrapped(s, 12, 18); d.blank(2) }
func (d *pdfDoc) h3(s string)    { d.blank(4); d.addWrapped(s, 10.5, 15) }
func (d *pdfDoc) p(s string)     { d.addWrapped(s, 10, 14) }
func (d *pdfDoc) code(s string)  { d.addWrapped(s, 9, 12.5) }
func (d *pdfDoc) blank(pt float64) {
	if !d.truncated {
		d.curY -= pt
	}
}

func (d *pdfDoc) bytes() ([]byte, error) {
	totalPages := len(d.pages)
	// Objects:
	// 1: Catalog, 2: Pages, 3: Type0 /F1, 4: CIDFontType0, 5: FontDescriptor
	// 6 + 2*i: Page i, 6 + 2*i + 1: Content stream i
	numObjs := 5 + totalPages*2
	offsets := make([]int, numObjs+1)

	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n")

	writeObj := func(id int, body string) {
		offsets[id] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", id, body)
	}

	kids := make([]string, 0, totalPages)
	for i := range totalPages {
		kids = append(kids, fmt.Sprintf("%d 0 R", 6+i*2))
	}

	writeObj(1, "<< /Type /Catalog /Pages 2 0 R >>")
	writeObj(2, fmt.Sprintf("<< /Type /Pages /Kids [ %s ] /Count %d >>", strings.Join(kids, " "), totalPages))
	writeObj(3, "<< /Type /Font /Subtype /Type0 /BaseFont /MSungStd-Light /Encoding /UniCNS-UTF16-H /DescendantFonts [4 0 R] >>")
	writeObj(4, "<< /Type /Font /Subtype /CIDFontType0 /BaseFont /MSungStd-Light /CIDSystemInfo << /Registry (Adobe) /Ordering (CNS1) /Supplement 7 >> /FontDescriptor 5 0 R /DW 1000 /W [ 1 95 500 ] >>")
	writeObj(5, "<< /Type /FontDescriptor /FontName /MSungStd-Light /Flags 6 /FontBBox [-160 -249 1015 888] /ItalicAngle 0 /Ascent 888 /Descent -249 /CapHeight 700 /StemV 80 >>")

	for i, pageLines := range d.pages {
		pageID := 6 + i*2
		streamID := pageID + 1
		writeObj(pageID, fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>",
			pdfPageWidth, pdfPageHeight, streamID))

		var stream bytes.Buffer
		y := pdfPageHeight - pdfTopMargin
		for _, ln := range pageLines {
			y -= ln.leading
			if ln.text != "" {
				fmt.Fprintf(&stream, "BT /F1 %.1f Tf %.2f %.2f Td %s Tj ET\n",
					ln.fontSize, pdfLeftMargin, y, encodeUTF16BEHex(ln.text))
			}
		}
		footer := fmt.Sprintf("Pointer 影響評估報告 · 第 %d / %d 頁", i+1, totalPages)
		fmt.Fprintf(&stream, "BT /F1 8.5 Tf %.2f %.2f Td %s Tj ET\n",
			pdfLeftMargin, 24.0, encodeUTF16BEHex(footer))

		streamBytes := stream.Bytes()
		offsets[streamID] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n<< /Length %d >>\nstream\n%sendstream\nendobj\n",
			streamID, len(streamBytes), streamBytes)
	}

	xrefOffset := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n", numObjs+1)
	buf.WriteString("0000000000 65535 f \n")
	for id := 1; id <= numObjs; id++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[id])
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", numObjs+1, xrefOffset)
	return buf.Bytes(), nil
}

func renderVulnHeaderPDF(d *pdfDoc, v ReportVulnerability) {
	titleSuffix := ""
	if v.Title != nil && *v.Title != "" {
		titleSuffix = "（" + *v.Title + "）"
	}
	d.h1(fmt.Sprintf("影響評估報告：%s%s", v.Key, titleSuffix))
	d.p("漏洞編號：" + v.Key)
	if len(v.Aliases) > 0 {
		d.p("別名：" + strings.Join(v.Aliases, ", "))
	}
	d.p("嚴重度與急迫性：" + cvssSummary(v.Score, v.Severity, v.Immediate, v.KEV))
	statusText := "尚未經可信來源確認"
	if v.Confirmed {
		statusText = "已確認"
	}
	if v.Withdrawn {
		statusText += "（已撤回）"
	}
	d.p("情資狀態：" + statusText)
	d.p(fmt.Sprintf("發布／更新時間：%s / %s", formatTime(v.PublishedAt), v.UpdatedAt.UTC().Format("2006-01-02 15:04 UTC")))
	if v.Description != nil && v.Description.Text != "" {
		d.h3("漏洞概要（" + v.Description.Source + "）")
		d.p(v.Description.Text)
	}
	if v.Exploitation != nil {
		line := "KEV 列入時間：" + formatTime(v.Exploitation.ListedAt)
		if v.Exploitation.Action != nil {
			line += " · 處置：" + *v.Exploitation.Action
		}
		if v.Exploitation.DueDate != nil {
			line += " · 期限：" + *v.Exploitation.DueDate
		}
		d.p(line)
	}
	if len(v.AffectedPackages) > 0 {
		d.h3("公告受影響套件與修補版本")
		for _, ap := range v.AffectedPackages {
			otherwiseText := ap.Otherwise
			if ap.Otherwise == "unknown" {
				otherwiseText = "版本範圍不明（未知）"
			} else if ap.Otherwise == "unaffected" {
				otherwiseText = "未受影響"
			} else if ap.Otherwise == "affected" {
				otherwiseText = "受影響"
			}
			spanParts := make([]string, 0, len(ap.Spans))
			for _, sp := range ap.Spans {
				spanParts = append(spanParts, formatSpan(sp))
			}
			fixedText := "未知"
			if len(ap.Fixed) > 0 {
				fixedText = strings.Join(ap.Fixed, ", ")
			}
			d.p(fmt.Sprintf("- %s | 範圍外：%s | 範圍：%s | 修補：%s | 來源：%s (%s)",
				ap.Package, otherwiseText, strings.Join(spanParts, "; "), fixedText, ap.Source, ap.Trust))
		}
	}
}

func renderStage2PDF(d *pdfDoc, s2 ReportStage2) {
	d.h2("區塊二：受影響功能面與程式碼使用分析")
	d.h3("受影響功能面（公開情資 AI 萃取）")
	stateLine := "萃取狀態：" + s2.Surfaces.State
	if s2.Surfaces.Outdated {
		stateLine += "（已有更新情資待重新萃取）"
	}
	d.p(stateLine)

	readyCount := 0
	for _, sf := range s2.Surfaces.Items {
		if sf.Status == "ready" {
			readyCount++
		}
	}
	if len(s2.Surfaces.Items) == 0 || readyCount == 0 {
		d.p("功能面資訊不足，未對公開情資範圍外進行臆測。")
	}
	for _, sf := range s2.Surfaces.Items {
		pkg := sf.PackageKey
		if pkg == "" {
			pkg = "通用功能面"
		}
		d.p(fmt.Sprintf("* %s（修訂 #%d · %s）", pkg, sf.Revision, sf.Status))
		if sf.Status == "insufficient" {
			d.p("  結論：功能面資訊不足")
		} else {
			if sf.Summary != "" {
				d.p("  摘要：" + sf.Summary)
			}
			if len(sf.AffectedModules) > 0 {
				d.p("  受影響模組：" + strings.Join(sf.AffectedModules, ", "))
			}
			if len(sf.AffectedSymbols) > 0 {
				d.p("  受影響符號：" + strings.Join(sf.AffectedSymbols, ", "))
			}
			if sf.RequiredConditions != "" {
				d.p("  觸發條件：" + sf.RequiredConditions)
			}
		}
		for _, ct := range sf.Citations {
			d.p(fmt.Sprintf("  出處 [%d]：%s (%s) %s — %s", ct.Number, ct.Source, ct.Trust, ct.Title, ct.URL))
		}
	}

	d.h3("程式碼使用判定與證據鏈")
	if len(s2.CodeUsageEntries) == 0 {
		d.p("目前沒有確認命中的建置項目。")
		return
	}
	for _, entry := range s2.CodeUsageEntries {
		d.p(fmt.Sprintf("* %s · %s (%s) · %s [判定 #%d]",
			entry.Service.Name, entry.Build.Name, entry.Build.Version, entry.Component, entry.AssessmentID))
		if entry.Source != nil && (entry.Source.RepoURL != nil || entry.Source.CommitSHA != nil) {
			repo, branch, sha := "—", "—", "—"
			if entry.Source.RepoURL != nil && *entry.Source.RepoURL != "" {
				repo = *entry.Source.RepoURL
			}
			if entry.Source.Branch != nil && *entry.Source.Branch != "" {
				branch = *entry.Source.Branch
			}
			if entry.Source.CommitSHA != nil && *entry.Source.CommitSHA != "" {
				sha = *entry.Source.CommitSHA
			}
			d.p(fmt.Sprintf("  原始碼座標：%s | 分支：%s | commit：%s", repo, branch, sha))
		} else {
			d.p("  原始碼座標：未綁定原始碼座標")
		}
		cu := entry.CodeUsage
		d.p("  程式碼使用判定：" + codeUsageLabel(cu))
		if cu == nil {
			continue
		}
		if cu.Verdict == "not_used" {
			d.p("  待人工確認註記：AI 研判，待人工確認")
			if cu.SearchScope != "" {
				d.p("  搜尋範圍：" + cu.SearchScope)
			}
		}
		if cu.Verdict == "undetermined" {
			d.p("  無法判定原因：" + failureReasonText(cu.FailureReason) + "（絕不可視為不受影響）")
		}
		if cu.CachedFromID != nil {
			d.p(fmt.Sprintf("  分析快取來源：沿用判定 #%d", *cu.CachedFromID))
		}
		for idx, item := range cu.EvidenceChain {
			d.p(fmt.Sprintf("  證據鏈 %d 相依路徑：%s", idx+1, formatPathSteps(item.DependencyPath, "直接／應用程式層")))
			for _, site := range item.CallSites {
				loc := fmt.Sprintf("%s:%d", site.File, site.Line)
				if site.Symbol != "" {
					loc += " · " + site.Symbol
				}
				if site.Kind != "" {
					loc += " (" + site.Kind + ")"
				}
				d.p("    呼叫點：" + loc)
				if site.Snippet != "" {
					d.code("    " + site.Snippet)
				}
			}
		}
		if cu.ReviewedAt != nil {
			reviewer := "—"
			if cu.ReviewedBy != nil {
				reviewer = cu.ReviewedBy.Name
			}
			conclusion, action, note := "—", "—", ""
			if cu.ReviewConclusion != nil {
				conclusion = *cu.ReviewConclusion
			}
			if cu.ReviewAction != nil {
				action = *cu.ReviewAction
			}
			if cu.ReviewNote != nil {
				note = *cu.ReviewNote
			}
			d.p(fmt.Sprintf("  人工確認：%s 於 %s 確認為 %s（處置：%s）· %s",
				reviewer, cu.ReviewedAt.UTC().Format("2006-01-02 15:04 UTC"), conclusion, action, note))
		}
	}
}

func renderVulnerabilityPDF(rep VulnerabilityReport) ([]byte, error) {
	d := newPDFDoc()
	renderVulnHeaderPDF(d, rep.Vulnerability)
	d.p("報告產出時間：" + rep.GeneratedAt.UTC().Format("2006-01-02 15:04 UTC"))
	d.p(fmt.Sprintf("受影響服務總數：%d", rep.TotalServices))
	if rep.Truncated {
		d.p(fmt.Sprintf("注意：受影響項目超過單份報告顯示上限（總受影響服務數：%d），以下僅顯示截斷後內容。", rep.TotalServices))
	}

	d.h2("區塊一：版本與部署影響")
	if len(rep.Stage1.Services) == 0 {
		d.p("目前可見服務中無命中或追蹤中項目。")
	}
	for _, svc := range rep.Stage1.Services {
		teamName := "未指定團隊"
		if svc.Team != nil {
			teamName = svc.Team.Name
		}
		d.h3(fmt.Sprintf("服務：%s / %s（負責團隊：%s）", svc.Project.Name, svc.Service.Name, teamName))
		for _, al := range svc.Alerts {
			env := "建置預警"
			if al.Environment != nil {
				env = *al.Environment
			}
			d.p(fmt.Sprintf("- 告警 #%d [%s] · %s · %s · 程式碼使用：%s",
				al.ID, alertStateLabel(al.State), al.Urgency, env, codeUsageVerdictText(al.CodeUsageVerdict)))
		}
		for _, env := range svc.Environments {
			for _, ver := range env.Versions {
				verdictText := ver.Verdict
				if ver.Verdict == "unknown" && ver.Reason != nil && *ver.Reason == "unlisted_version" {
					verdictText = "版本範圍不明（未知）"
				} else if ver.Verdict == "unknown" {
					verdictText = "無法判定（未比對）"
				}
				d.p(fmt.Sprintf("- 環境 %s (%s) · 建置 %s · %s", env.Name, env.State, ver.Build, verdictText))
			}
		}
		for _, hit := range svc.Hits {
			verdict := hit.Verdict
			if hit.Verdict == "undetermined" && hit.Reason == "unlisted_version" {
				verdict = "版本範圍不明（未知）"
			}
			comp := strings.TrimSpace(hit.Component.Name + " " + hit.Component.Version)
			d.p(fmt.Sprintf("- 命中：建置 %s (%s) · %s · %s (%s) · 路徑：%s · 運行：%s",
				hit.Build.Name, hit.Build.Version, comp, verdict, hit.Reason,
				formatPathSteps(hit.Path, "未提供相依路徑"), formatRunning(hit.Running)))
		}
	}
	if len(rep.Stage1.UnlistedUnknownBuilds) > 0 {
		d.h3("版本範圍不明（未知）之建置")
		for _, u := range rep.Stage1.UnlistedUnknownBuilds {
			d.p(fmt.Sprintf("- %s · %s (%s) · SBOM #%d · %s · 版本範圍不明（未知）",
				u.Service.Name, u.Build.Name, u.Build.Version, u.SbomID, u.Component))
		}
	}

	renderStage2PDF(d, rep.Stage2)
	return d.bytes()
}

func renderAlertPDF(rep AlertReport) ([]byte, error) {
	d := newPDFDoc()
	renderVulnHeaderPDF(d, rep.Vulnerability)
	a := rep.Alert
	d.h2("告警摘要")
	d.p(fmt.Sprintf("告警編號：#%d（%s）· 服務：%s / %s", a.ID, a.Kind, a.Project.Name, a.Service.Name))
	d.p(fmt.Sprintf("處理狀態：%s · 結論：%s · 程式碼使用：%s",
		alertStateLabel(a.State), a.Standing, codeUsageVerdictText(a.CodeUsageVerdict)))
	d.p(fmt.Sprintf("開啟時間：%s · 結案時間：%s", formatTime(&a.OpenedAt), formatTime(a.ClosedAt)))

	d.h2("區塊一：版本與部署影響")
	for _, v := range rep.Stage1.Versions {
		line := fmt.Sprintf("- 建置 %s (%s) · 狀態：%s", v.Name, v.Version, v.State)
		if v.Assessment != nil {
			line += fmt.Sprintf(" · %s (%s) · %s · 路徑：%s",
				v.Assessment.Verdict, v.Assessment.Reason, v.Assessment.Component,
				formatPathSteps(v.Assessment.Path, "未提供相依路徑"))
		}
		d.p(line)
	}
	if len(rep.Stage1.UnlistedUnknownBuilds) > 0 {
		d.h3("同環境版本範圍不明（未知）之建置")
		for _, u := range rep.Stage1.UnlistedUnknownBuilds {
			d.p(fmt.Sprintf("- %s · %s (%s) · %s · 版本範圍不明（未知）",
				u.Service.Name, u.Build.Name, u.Build.Version, u.Component))
		}
	}

	renderStage2PDF(d, rep.Stage2)

	d.h2("處置狀態與核准歷程")
	for _, blk := range a.Blockers {
		d.p(fmt.Sprintf("- 阻礙條件：%s（%s）", blk.Code, strings.Join(blk.Builds, ", ")))
	}
	for _, req := range a.Requests {
		dec := "待審核"
		if req.Decision != nil {
			dec = *req.Decision
		}
		d.p(fmt.Sprintf("- 接受風險 #%d：%s · 決定：%s · 理由：%s",
			req.ID, strings.Join(req.Builds, ", "), dec, req.Rationale))
	}
	for _, act := range a.Activities {
		actor := "系統"
		if act.Actor != nil {
			actor = act.Actor.Name
		}
		note := ""
		if act.Note != nil {
			note = " · " + *act.Note
		}
		d.p(fmt.Sprintf("- %s · %s (%s)%s",
			act.At.UTC().Format("2006-01-02 15:04 UTC"), act.Action, actor, note))
	}
	return d.bytes()
}
