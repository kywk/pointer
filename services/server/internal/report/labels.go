package report

import (
	"fmt"
	"strings"
	"time"
)

func severityLabel(s string) string {
	switch s {
	case "critical":
		return "嚴重"
	case "high":
		return "重"
	case "medium":
		return "中"
	case "low":
		return "輕"
	default:
		return "未評分"
	}
}

func cvssSummary(score *float64, severity string, immediate, kev bool) string {
	base := "CVSS 未評分"
	if score != nil && *score > 0 {
		base = fmt.Sprintf("CVSS %.1f · %s", *score, severityLabel(severity))
	}
	var tags []string
	tags = append(tags, base)
	if immediate {
		tags = append(tags, "立即處理")
	}
	if kev {
		tags = append(tags, "KEV（已知遭利用）")
	}
	return strings.Join(tags, " · ")
}

func codeUsageLabel(cu *CodeUsageAssessment) string {
	if cu == nil {
		return "尚未分析"
	}
	switch cu.Verdict {
	case "used":
		return "確認使用"
	case "possibly_used":
		return "疑似使用"
	case "not_used":
		if cu.ReviewedAt != nil {
			return "未發現使用（人工已確認）"
		}
		return "未發現使用（AI 研判，待人工確認）"
	case "undetermined":
		return "無法判定"
	case "pending":
		return "分析中"
	default:
		return cu.Verdict
	}
}

func codeUsageVerdictText(v *string) string {
	if v == nil {
		return "尚未分析"
	}
	switch *v {
	case "used":
		return "確認使用"
	case "possibly_used":
		return "疑似使用"
	case "not_used":
		return "未發現使用"
	case "undetermined":
		return "無法判定"
	case "pending":
		return "分析中"
	default:
		return *v
	}
}

func failureReasonText(code string) string {
	switch code {
	case "missing_coordinates":
		return "缺少原始碼座標（missing_coordinates）"
	case "agent_not_configured", "agent_off":
		return "受控分析代理未啟用（" + code + "）"
	case "agent_timeout":
		return "受控分析代理分析逾時（agent_timeout）"
	case "agent_unauthorized":
		return "受控分析代理無權限存取儲存庫（agent_unauthorized）"
	case "unsupported_language":
		return "不支援的程式語言或建置系統（unsupported_language）"
	case "agent_failed":
		return "受控分析代理執行失敗（agent_failed）"
	case "":
		return "無法判定"
	default:
		return code
	}
}

func formatPathSteps(path []Step, fallback string) string {
	if path == nil {
		return fallback
	}
	if len(path) == 0 {
		return "直接相依"
	}
	parts := make([]string, 0, len(path))
	for _, s := range path {
		if s.Version != "" {
			parts = append(parts, s.Name+" "+s.Version)
		} else {
			parts = append(parts, s.Name)
		}
	}
	return strings.Join(parts, " → ")
}

func formatRunning(running []Running) string {
	if len(running) == 0 {
		return "無運行紀錄"
	}
	parts := make([]string, 0, len(running))
	for _, r := range running {
		cnt := "數量未回報"
		if r.Count != nil {
			cnt = fmt.Sprintf("%d 個實例", *r.Count)
		}
		if r.Status == "removal_reported" {
			cnt += "（已回報移除）"
		}
		parts = append(parts, fmt.Sprintf("%s：%s", r.Environment, cnt))
	}
	return strings.Join(parts, "；")
}

func formatTime(t *time.Time) string {
	if t == nil {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func alertStateLabel(s string) string {
	switch s {
	case "open":
		return "新發現"
	case "acknowledged":
		return "已確認"
	case "working":
		return "處理中"
	case "fixed":
		return "已修復，待驗證"
	case "accepted":
		return "接受風險"
	case "review":
		return "重新審查"
	case "closed":
		return "已驗證結案"
	case "excluded":
		return "確認不受影響"
	case "promoted":
		return "已轉為正式環境告警"
	default:
		return s
	}
}

func formatSpan(sp Span) string {
	if sp.Exact != nil {
		return "= " + *sp.Exact
	}
	var parts []string
	if sp.From != nil {
		parts = append(parts, ">= "+*sp.From)
	}
	if sp.After != nil {
		parts = append(parts, "> "+*sp.After)
	}
	if sp.Before != nil {
		parts = append(parts, "< "+*sp.Before)
	}
	if sp.Through != nil {
		parts = append(parts, "<= "+*sp.Through)
	}
	if len(parts) == 0 {
		return sp.Status
	}
	return sp.Status + ": " + strings.Join(parts, " ")
}
