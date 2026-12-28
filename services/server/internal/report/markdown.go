package report

import (
	"bytes"
	"fmt"
	"strings"
)

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "[", `\[`)
	s = strings.ReplaceAll(s, "]", `\]`)
	return s
}

func mdInlineText(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "[", `\[`)
	s = strings.ReplaceAll(s, "]", `\]`)
	return s
}

func writeQuotedBlock(b *bytes.Buffer, s string) {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	for line := range strings.SplitSeq(s, "\n") {
		line = strings.ReplaceAll(line, "[", `\[`)
		line = strings.ReplaceAll(line, "]", `\]`)
		b.WriteString("> ")
		b.WriteString(line)
		b.WriteByte('\n')
	}
}

func maxBacktickRun(s string) int {
	maxRun, cur := 0, 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			cur++
			if cur > maxRun {
				maxRun = cur
			}
		} else {
			cur = 0
		}
	}
	return maxRun
}

func mdInlineCode(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	delim := strings.Repeat("`", maxBacktickRun(s)+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		return delim + " " + s + " " + delim
	}
	return delim + s + delim
}

func writeCodeBlock(b *bytes.Buffer, lang, snippet string) {
	fence := strings.Repeat("`", max(3, maxBacktickRun(snippet)+1))
	fmt.Fprintf(b, "%s%s\n%s\n%s\n\n", fence, lang, snippet, fence)
}

func writeVulnHeaderMD(b *bytes.Buffer, v ReportVulnerability) {
	titleSuffix := ""
	if v.Title != nil && *v.Title != "" {
		titleSuffix = "（" + mdInlineText(*v.Title) + "）"
	}
	fmt.Fprintf(b, "# 影響評估報告：%s%s\n\n", mdInlineText(v.Key), titleSuffix)
	fmt.Fprintf(b, "- **漏洞編號**：%s\n", mdInlineText(v.Key))
	if len(v.Aliases) > 0 {
		fmt.Fprintf(b, "- **別名**：%s\n", mdInlineText(strings.Join(v.Aliases, ", ")))
	}
	fmt.Fprintf(b, "- **嚴重度與急迫性**：%s\n", cvssSummary(v.Score, v.Severity, v.Immediate, v.KEV))
	statusText := "尚未經可信來源確認"
	if v.Confirmed {
		statusText = "已確認"
	}
	if v.Withdrawn {
		statusText += "（已撤回）"
	}
	fmt.Fprintf(b, "- **情資狀態**：%s\n", statusText)
	fmt.Fprintf(b, "- **發布／更新時間**：%s / %s\n", formatTime(v.PublishedAt), v.UpdatedAt.UTC().Format("2006-01-02 15:04 UTC"))
	if v.Description != nil && v.Description.Text != "" {
		fmt.Fprintf(b, "\n### 漏洞概要（%s）\n\n", mdInlineText(v.Description.Source))
		writeQuotedBlock(b, v.Description.Text)
	}
	if v.Exploitation != nil {
		fmt.Fprintf(b, "\n- **KEV 列入時間**：%s", formatTime(v.Exploitation.ListedAt))
		if v.Exploitation.Action != nil {
			fmt.Fprintf(b, " · **處置要求**：%s", mdInlineText(*v.Exploitation.Action))
		}
		if v.Exploitation.DueDate != nil {
			fmt.Fprintf(b, " · **期限**：%s", mdInlineText(*v.Exploitation.DueDate))
		}
		b.WriteByte('\n')
	}
	if len(v.AffectedPackages) > 0 {
		b.WriteString("\n### 公告受影響套件與修補版本\n\n")
		b.WriteString("| 套件 | 釋出版本 | 範圍外預設 | 受影響範圍 | 修補版本 | 來源 |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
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
			rel := ap.Release
			if rel == "" {
				rel = "—"
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s (%s) |\n",
				mdCell(ap.Package), mdCell(rel), mdCell(otherwiseText),
				mdCell(strings.Join(spanParts, "; ")), mdCell(fixedText),
				mdCell(ap.Source), mdCell(ap.Trust))
		}
	}
	b.WriteByte('\n')
}

func writeStage2MD(b *bytes.Buffer, s2 ReportStage2) {
	b.WriteString("## 區塊二：受影響功能面與程式碼使用分析\n\n")
	b.WriteString("### 受影響功能面（公開情資 AI 萃取）\n\n")
	fmt.Fprintf(b, "- **萃取狀態**：%s", s2.Surfaces.State)
	if s2.Surfaces.Outdated {
		b.WriteString("（已有更新情資待重新萃取）")
	}
	b.WriteString("\n\n")

	readyCount := 0
	for _, sf := range s2.Surfaces.Items {
		if sf.Status == "ready" {
			readyCount++
		}
	}
	if len(s2.Surfaces.Items) == 0 || readyCount == 0 {
		b.WriteString("功能面資訊不足，未對公開情資範圍外進行臆測。\n\n")
	}
	for _, sf := range s2.Surfaces.Items {
		pkg := sf.PackageKey
		if pkg == "" {
			pkg = "通用功能面"
		}
		fmt.Fprintf(b, "#### %s（修訂 #%d · %s）\n\n", mdInlineText(pkg), sf.Revision, mdInlineText(sf.Status))
		if sf.Status == "insufficient" {
			b.WriteString("- 結論：功能面資訊不足\n")
		} else {
			if sf.Summary != "" {
				fmt.Fprintf(b, "- **功能面摘要**：%s\n", mdInlineText(sf.Summary))
			}
			if len(sf.AffectedModules) > 0 {
				fmt.Fprintf(b, "- **受影響模組**：%s\n", mdInlineText(strings.Join(sf.AffectedModules, ", ")))
			}
			if len(sf.AffectedSymbols) > 0 {
				fmt.Fprintf(b, "- **受影響符號**：%s\n", mdInlineText(strings.Join(sf.AffectedSymbols, ", ")))
			}
			if sf.RequiredConditions != "" {
				fmt.Fprintf(b, "- **觸發條件**：%s\n", mdInlineText(sf.RequiredConditions))
			}
		}
		confStr := "—"
		if sf.Confidence != nil {
			confStr = fmt.Sprintf("%.2f", *sf.Confidence)
		}
		fmt.Fprintf(b, "- **模型／代理**：%s (%s) · **信心度**：%s · **產出時間**：%s\n",
			mdInlineText(sf.Provider), mdInlineText(sf.Generator), confStr, sf.GeneratedAt.UTC().Format("2006-01-02 15:04 UTC"))
		if len(sf.Citations) > 0 {
			b.WriteString("\n| 編號 | 來源 | 信任等級 | 標題 | 參考位址 |\n")
			b.WriteString("| --- | --- | --- | --- | --- |\n")
			for _, ct := range sf.Citations {
				fmt.Fprintf(b, "| [%d] | %s | %s | %s | %s |\n",
					ct.Number, mdCell(ct.Source), mdCell(ct.Trust), mdCell(ct.Title), mdCell(mdInlineCode(ct.URL)))
			}
		}
		b.WriteByte('\n')
	}

	b.WriteString("### 程式碼使用判定與證據鏈\n\n")
	if len(s2.CodeUsageEntries) == 0 {
		b.WriteString("目前沒有確認命中的建置項目。\n\n")
		return
	}
	for _, entry := range s2.CodeUsageEntries {
		fmt.Fprintf(b, "#### %s · %s (%s) · %s [判定 #%d]\n\n",
			mdInlineText(entry.Service.Name), mdInlineText(entry.Build.Name), mdInlineText(entry.Build.Version), mdInlineText(entry.Component), entry.AssessmentID)
		if entry.Source != nil && (entry.Source.RepoURL != nil || entry.Source.CommitSHA != nil) {
			repo := "—"
			if entry.Source.RepoURL != nil && *entry.Source.RepoURL != "" {
				repo = mdInlineCode(*entry.Source.RepoURL)
			}
			branch := "—"
			if entry.Source.Branch != nil && *entry.Source.Branch != "" {
				branch = mdInlineCode(*entry.Source.Branch)
			}
			sha := "—"
			if entry.Source.CommitSHA != nil && *entry.Source.CommitSHA != "" {
				sha = mdInlineCode(*entry.Source.CommitSHA)
			}
			provider := "—"
			if entry.Source.SourceProvider != nil && *entry.Source.SourceProvider != "" {
				provider = mdInlineText(*entry.Source.SourceProvider)
			}
			fmt.Fprintf(b, "- **原始碼座標**：repo %s · branch %s · commit %s · provider %s\n", repo, branch, sha, provider)
		} else {
			b.WriteString("- **原始碼座標**：未綁定原始碼座標\n")
		}

		cu := entry.CodeUsage
		fmt.Fprintf(b, "- **程式碼使用判定**：%s\n", codeUsageLabel(cu))
		if cu == nil {
			b.WriteByte('\n')
			continue
		}
		if cu.Confidence != nil {
			fmt.Fprintf(b, "- **判定信心度**：%.2f\n", *cu.Confidence)
		}
		if cu.Verdict == "not_used" {
			b.WriteString("- **待人工確認註記**：AI 研判，待人工確認\n")
			if cu.SearchScope != "" {
				fmt.Fprintf(b, "- **搜尋範圍**：%s\n", mdInlineText(cu.SearchScope))
			}
		}
		if cu.Verdict == "undetermined" {
			fmt.Fprintf(b, "- **無法判定原因**：%s（絕不可視為不受影響）\n", mdInlineText(failureReasonText(cu.FailureReason)))
		}
		if cu.CachedFromID != nil {
			fmt.Fprintf(b, "- **分析快取來源**：沿用判定 #%d（sourceHash: %s）\n", *cu.CachedFromID, mdInlineCode(cu.SourceHash))
		}
		if len(cu.EvidenceChain) > 0 {
			b.WriteString("\n**證據鏈（相依路徑 → 程式碼呼叫點）**：\n\n")
			for idx, item := range cu.EvidenceChain {
				fmt.Fprintf(b, "%d. **相依路徑**：%s\n\n", idx+1, mdInlineText(formatPathSteps(item.DependencyPath, "直接／應用程式層")))
				for _, site := range item.CallSites {
					loc := fmt.Sprintf("%s:%d", site.File, site.Line)
					if site.Column != nil {
						loc = fmt.Sprintf("%s:%d:%d", site.File, site.Line, *site.Column)
					}
					meta := mdInlineCode(loc)
					if site.Symbol != "" {
						meta += " · 符號 " + mdInlineCode(site.Symbol)
					}
					if site.Kind != "" {
						meta += " · " + mdInlineText(site.Kind)
					}
					fmt.Fprintf(b, "   - 呼叫點：%s\n\n", meta)
					if site.Snippet != "" {
						writeCodeBlock(b, "", site.Snippet)
					}
				}
			}
		}
		if cu.ReviewedAt != nil {
			reviewer := "—"
			if cu.ReviewedBy != nil {
				reviewer = mdInlineText(cu.ReviewedBy.Name)
			}
			conclusion := "—"
			if cu.ReviewConclusion != nil {
				conclusion = mdInlineText(*cu.ReviewConclusion)
			}
			action := "—"
			if cu.ReviewAction != nil {
				action = mdInlineText(*cu.ReviewAction)
			}
			note := ""
			if cu.ReviewNote != nil {
				note = mdInlineText(*cu.ReviewNote)
			}
			fmt.Fprintf(b, "- **人工確認紀錄**：%s 於 %s 確認為 `%s`（處置：%s）· 備註：%s\n",
				reviewer, cu.ReviewedAt.UTC().Format("2006-01-02 15:04 UTC"), conclusion, action, note)
		}
		b.WriteByte('\n')
	}
}

func renderVulnerabilityMarkdown(rep VulnerabilityReport) []byte {
	var b bytes.Buffer
	writeVulnHeaderMD(&b, rep.Vulnerability)
	fmt.Fprintf(&b, "- **報告產出時間**：%s\n", rep.GeneratedAt.UTC().Format("2006-01-02 15:04 UTC"))
	fmt.Fprintf(&b, "- **受影響服務總數**：%d\n", rep.TotalServices)
	if rep.Truncated {
		fmt.Fprintf(&b, "\n> **注意**：受影響項目超過單份報告顯示上限（總受影響服務數：%d），以下內容已依優先順序截斷。\n", rep.TotalServices)
	}
	b.WriteString("\n## 區塊一：版本與部署影響\n\n")
	if len(rep.Stage1.Services) == 0 {
		b.WriteString("目前可見服務中無命中或追蹤中項目。\n\n")
	}
	for _, svc := range rep.Stage1.Services {
		teamName := "未指定團隊"
		if svc.Team != nil {
			teamName = svc.Team.Name
		}
		fmt.Fprintf(&b, "### 服務：%s / %s（負責團隊：%s）\n\n", mdInlineText(svc.Project.Name), mdInlineText(svc.Service.Name), mdInlineText(teamName))
		if len(svc.Alerts) > 0 {
			b.WriteString("| 告警編號 | 狀態 | 急迫性 | 環境 | 程式碼使用判定 | 負責人 |\n")
			b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
			for _, al := range svc.Alerts {
				env := "建置預警"
				if al.Environment != nil {
					env = *al.Environment
				}
				assignee := "未指派"
				if al.Assignee != nil {
					assignee = al.Assignee.Name
				}
				fmt.Fprintf(&b, "| #%d | %s | %s | %s | %s | %s |\n",
					al.ID, mdCell(alertStateLabel(al.State)), mdCell(al.Urgency), mdCell(env),
					mdCell(codeUsageVerdictText(al.CodeUsageVerdict)), mdCell(assignee))
			}
			b.WriteByte('\n')
		}
		if len(svc.Environments) > 0 {
			b.WriteString("| 環境 | 正式環境 | 快照狀態 | 建置版本 | 實例數 | 部署狀態 | 比對判定 |\n")
			b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
			for _, env := range svc.Environments {
				prod := "否"
				if env.Production {
					prod = "是"
				}
				if len(env.Versions) == 0 {
					fmt.Fprintf(&b, "| %s | %s | %s | — | — | — | — |\n",
						mdCell(env.Name), prod, mdCell(env.State))
					continue
				}
				for _, ver := range env.Versions {
					cnt := "未回報"
					if ver.Count != nil {
						cnt = fmt.Sprint(*ver.Count)
					}
					verdictText := ver.Verdict
					if ver.Verdict == "unknown" && ver.Reason != nil && *ver.Reason == "unlisted_version" {
						verdictText = "版本範圍不明（未知）"
					} else if ver.Verdict == "unknown" {
						verdictText = "無法判定（未比對）"
					}
					fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n",
						mdCell(env.Name), prod, mdCell(env.State), mdCell(ver.Build), cnt, mdCell(ver.Status), mdCell(verdictText))
				}
			}
			b.WriteByte('\n')
		}
		if len(svc.Hits) > 0 {
			if svc.TotalHits > len(svc.Hits) {
				fmt.Fprintf(&b, "（此服務共有 %d 筆命中，顯示前 %d 筆）\n\n", svc.TotalHits, len(svc.Hits))
			}
			b.WriteString("| 建置 | 元件 | 類別 | 判定 | 原因 | 急迫性 | 相依路徑 | 運行環境 |\n")
			b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- |\n")
			for _, hit := range svc.Hits {
				verdict := hit.Verdict
				if hit.Verdict == "undetermined" && hit.Reason == "unlisted_version" {
					verdict = "版本範圍不明（未知）"
				}
				comp := strings.TrimSpace(hit.Component.Name + " " + hit.Component.Version)
				fmt.Fprintf(&b, "| %s (%s) | %s | %s | %s | %s | %s | %s | %s |\n",
					mdCell(hit.Build.Name), mdCell(hit.Build.Version), mdCell(comp), mdCell(hit.Component.Category),
					mdCell(verdict), mdCell(hit.Reason), mdCell(hit.Urgency),
					mdCell(formatPathSteps(hit.Path, "未提供相依路徑")), mdCell(formatRunning(hit.Running)))
			}
			b.WriteByte('\n')
		}
	}

	if len(rep.Stage1.UnlistedUnknownBuilds) > 0 {
		b.WriteString("### 版本範圍不明（未知）之建置\n\n")
		b.WriteString("以下建置版本的元件落在公告未涵蓋的版本範圍內，**嚴禁視為不受影響**。\n\n")
		b.WriteString("| 服務 | 建置 | SBOM ID | 元件 | 狀態 |\n")
		b.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, u := range rep.Stage1.UnlistedUnknownBuilds {
			fmt.Fprintf(&b, "| %s | %s (%s) | %d | %s | 版本範圍不明（未知） |\n",
				mdCell(u.Service.Name), mdCell(u.Build.Name), mdCell(u.Build.Version), u.SbomID, mdCell(u.Component))
		}
		b.WriteByte('\n')
	}

	writeStage2MD(&b, rep.Stage2)
	return b.Bytes()
}

func renderAlertMarkdown(rep AlertReport) []byte {
	var b bytes.Buffer
	writeVulnHeaderMD(&b, rep.Vulnerability)
	a := rep.Alert
	b.WriteString("## 告警摘要\n\n")
	fmt.Fprintf(&b, "- **報告產出時間**：%s\n", rep.GeneratedAt.UTC().Format("2006-01-02 15:04 UTC"))
	fmt.Fprintf(&b, "- **告警編號**：#%d（%s）\n", a.ID, a.Kind)
	fmt.Fprintf(&b, "- **服務／專案**：%s / %s\n", mdInlineText(a.Project.Name), mdInlineText(a.Service.Name))
	if a.Team != nil {
		fmt.Fprintf(&b, "- **負責團隊**：%s\n", mdInlineText(a.Team.Name))
	}
	if a.Environment != nil {
		fmt.Fprintf(&b, "- **部署環境**：%s（%s）\n", mdInlineText(a.Environment.Name), mdInlineText(a.Environment.State))
	}
	fmt.Fprintf(&b, "- **處理狀態**：%s（證據結論：%s）\n", alertStateLabel(a.State), mdInlineText(a.Standing))
	fmt.Fprintf(&b, "- **急迫性／嚴重度**：%s · %s\n", mdInlineText(a.Urgency), cvssSummary(a.Score, a.Severity, a.Immediate, a.KEV))
	fmt.Fprintf(&b, "- **程式碼使用判定**：%s\n", codeUsageVerdictText(a.CodeUsageVerdict))
	assignee := "未指派"
	if a.Assignee != nil {
		assignee = mdInlineText(a.Assignee.Name)
	}
	fmt.Fprintf(&b, "- **負責人**：%s\n", assignee)
	fmt.Fprintf(&b, "- **開啟時間**：%s · **結案時間**：%s · **接受風險到期**：%s\n\n",
		formatTime(&a.OpenedAt), formatTime(a.ClosedAt), formatTime(a.AcceptedUntil))

	b.WriteString("## 區塊一：版本與部署影響\n\n")
	if len(rep.Stage1.Versions) > 0 {
		b.WriteString("| 建置 | 版本 | 狀態 | 實例數 | 部署狀態 | 判定與元件 | 相依路徑 | 運行環境 |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, v := range rep.Stage1.Versions {
			cnt := "未回報"
			if v.Count != nil {
				cnt = fmt.Sprint(*v.Count)
			}
			depStatus := "—"
			if v.Status != nil {
				depStatus = *v.Status
			}
			assessText := "—"
			pathText := "—"
			runText := "—"
			if v.Assessment != nil {
				assessText = fmt.Sprintf("%s (%s) · %s", v.Assessment.Verdict, v.Assessment.Reason, v.Assessment.Component)
				pathText = formatPathSteps(v.Assessment.Path, "未提供相依路徑")
				runText = formatRunning(v.Assessment.Running)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s |\n",
				mdCell(v.Name), mdCell(v.Version), mdCell(v.State), cnt, mdCell(depStatus),
				mdCell(assessText), mdCell(pathText), mdCell(runText))
		}
		b.WriteByte('\n')
	}
	if len(rep.Stage1.UnlistedUnknownBuilds) > 0 {
		b.WriteString("### 同環境版本範圍不明（未知）之建置\n\n")
		b.WriteString("| 服務 | 建置 | SBOM ID | 元件 | 狀態 |\n")
		b.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, u := range rep.Stage1.UnlistedUnknownBuilds {
			fmt.Fprintf(&b, "| %s | %s (%s) | %d | %s | 版本範圍不明（未知） |\n",
				mdCell(u.Service.Name), mdCell(u.Build.Name), mdCell(u.Build.Version), u.SbomID, mdCell(u.Component))
		}
		b.WriteByte('\n')
	}

	writeStage2MD(&b, rep.Stage2)

	b.WriteString("## 處置狀態與核准歷程\n\n")
	if len(a.Blockers) > 0 {
		b.WriteString("### 結案阻礙條件\n\n")
		for _, blk := range a.Blockers {
			fmt.Fprintf(&b, "- `%s`：%s\n", mdInlineText(blk.Code), mdInlineText(strings.Join(blk.Builds, ", ")))
		}
		b.WriteByte('\n')
	}
	if len(a.Conflicts) > 0 {
		b.WriteString("### 部署證據衝突\n\n")
		for _, cf := range a.Conflicts {
			fmt.Fprintf(&b, "- `%s`：%s\n", mdInlineText(cf.Code), mdInlineText(strings.Join(cf.Builds, ", ")))
		}
		b.WriteByte('\n')
	}
	if len(a.Requests) > 0 {
		b.WriteString("### 接受風險申請與核准紀錄\n\n")
		b.WriteString("| 編號 | 涵蓋建置 | 理由 | 到期時間 | 申請人 | 決定 | 審核人 | 審核意見 |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, req := range a.Requests {
			dec := "待審核"
			if req.Decision != nil {
				dec = *req.Decision
			}
			decBy := "—"
			if req.DecidedBy != nil {
				decBy = req.DecidedBy.Name
			}
			reason := "—"
			if req.Reason != nil {
				reason = *req.Reason
			}
			fmt.Fprintf(&b, "| #%d | %s | %s | %s | %s | %s | %s | %s |\n",
				req.ID, mdCell(strings.Join(req.Builds, ", ")), mdCell(req.Rationale),
				req.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC"), mdCell(req.RequestedBy.Name),
				mdCell(dec), mdCell(decBy), mdCell(reason))
		}
		b.WriteByte('\n')
	}
	if len(a.Activities) > 0 {
		b.WriteString("### 活動與稽核歷程\n\n")
		b.WriteString("| 時間 | 動作 | 狀態變更 | 操作者 | 備註 |\n")
		b.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, act := range a.Activities {
			actor := "系統"
			if act.Actor != nil {
				actor = act.Actor.Name
			}
			transition := "—"
			if act.From != nil || act.To != nil {
				from, to := "—", "—"
				if act.From != nil {
					from = *act.From
				}
				if act.To != nil {
					to = *act.To
				}
				transition = from + " -> " + to
			}
			note := "—"
			if act.Note != nil {
				note = *act.Note
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
				act.At.UTC().Format("2006-01-02 15:04 UTC"), mdCell(act.Action), mdCell(transition), mdCell(actor), mdCell(note))
		}
		b.WriteByte('\n')
	}
	return b.Bytes()
}
