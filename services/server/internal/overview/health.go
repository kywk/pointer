package overview

import (
	"encoding/json"

	"pointer/server/internal/identity"
	"pointer/server/internal/platform"
)

type issue struct {
	Kind     string         `json:"kind"`
	Severity string         `json:"severity"`
	Code     string         `json:"code"`
	Params   map[string]any `json:"params,omitempty"`
	Message  string         `json:"message"`
	Target   string         `json:"target"`
}

// messages holds the sentence of every issue code. The codes never change.
var messages = map[string]string{
	"comparison_failed":  "風險比對失敗，目前的判定可能不完整，系統會自動重試。",
	"comparison_missing": "尚未匯入軟體清冊，沒有告警不代表安全。",
	"comparison_pending": "清冊比對中，部分服務的風險尚未評估完成。",
	"inventory_gaps":     "有 {count} 個服務的軟體清冊存在涵蓋缺口。",
	"source_failing":     "有 {count} 個公開情資來源同步失敗。",
	"source_overdue":     "有 {count} 個公開情資來源逾期未更新。",
	"source_none":        "尚未啟用公開情資來源，且未匯入離線情資包。",
	"agent_both":         "有 {undetermined} 筆程式碼使用分析無法判定，且近 24 小時有 {failed} 筆分析工作失敗或逾時。",
	"agent_undetermined": "有 {count} 筆程式碼使用分析無法判定，請檢查原始碼座標或重試分析。",
	"agent_failed":       "近 24 小時有 {count} 筆程式碼使用分析失敗或逾時。",
}

// condition tells how far the figures of the home page can be trusted.
type condition struct {
	Status            string  `json:"status"`
	AgentMode         string  `json:"agentMode"`
	AgentUndetermined int     `json:"agentUndetermined"`
	AgentFailed       int     `json:"agentFailed"`
	Issues            []issue `json:"issues"`
}

// stock and feeds are the parts of the inventory and sources sections that
// decide about the condition.
type stock struct {
	Comparison string `json:"comparison"`
	Incomplete int    `json:"incomplete"`
}

type feeds struct {
	Enabled int               `json:"enabled"`
	Failing int               `json:"failing"`
	Offline int               `json:"offline"`
	Overdue []json.RawMessage `json:"overdue"`
}

func health(c *identity.Call, inventory, sources json.RawMessage) (condition, error) {
	var out condition
	var s stock
	var f feeds
	if err := json.Unmarshal(inventory, &s); err != nil {
		return out, err
	}
	if err := json.Unmarshal(sources, &f); err != nil {
		return out, err
	}
	// OFFSET keeps one short lookup per result. A build that was imported again
	// has a newer revision, and the results of the former one no longer count.
	err := c.Row(`SELECT
  (SELECT mode FROM reachability_setting),
  (SELECT count(*) FROM build b JOIN code_usage_assessment cu ON cu.build_id=b.id AND cu.superseded_at IS NULL AND cu.verdict='undetermined'
   CROSS JOIN LATERAL (SELECT FROM assessment a WHERE a.id=cu.assessment_id AND a.revision_id=b.revision_id AND a.superseded_at IS NULL OFFSET 0) a
   WHERE b.retired_at IS NULL AND NOT b.historical AND b.service_id IN (SELECT id FROM visible_services($1))),
  (SELECT count(*) FROM visible_services($1) s
   JOIN build b ON b.service_id=s.id
   JOIN code_usage_assessment cu ON cu.build_id=b.id AND cu.superseded_at IS NULL
   JOIN analysis_job j ON j.code_usage_id=cu.id
   WHERE j.status IN ('failed','timed_out') AND coalesce(j.finished_at,j.created_at)>now()-interval '24 hours')`,
		c.AccountID).Scan(&out.AgentMode, &out.AgentUndetermined, &out.AgentFailed)
	if err != nil {
		return out, err
	}
	out.judge(s, f)
	return out, nil
}

// judge names every reason for doubt. The worst one decides the status.
func (o *condition) judge(s stock, f feeds) {
	o.Status, o.Issues = "healthy", []issue{}
	type figures = map[string]any
	add := func(kind, severity, target, code string, params figures) {
		o.Issues = append(o.Issues, issue{Kind: kind, Severity: severity, Code: code, Params: params, Message: platform.Fill(messages[code], params), Target: target})
		if o.Status != "critical" {
			o.Status = severity
		}
	}
	switch s.Comparison {
	case "failed":
		add("comparison", "critical", "/services", "comparison_failed", nil)
	case "missing":
		add("comparison", "warning", "/services", "comparison_missing", nil)
	case "pending":
		add("comparison", "warning", "/services", "comparison_pending", nil)
	}
	if s.Incomplete > 0 {
		add("inventory", "warning", "/services", "inventory_gaps", figures{"count": s.Incomplete})
	}
	if f.Failing > 0 {
		add("source", "critical", "/sources", "source_failing", figures{"count": f.Failing})
	}
	if n := len(f.Overdue); n > 0 {
		add("source", "warning", "/sources", "source_overdue", figures{"count": n})
	}
	if f.Enabled == 0 && f.Offline == 0 {
		add("source", "warning", "/sources", "source_none", nil)
	}
	const target = "/assessments?codeUsage=undetermined"
	switch {
	case o.AgentUndetermined > 0 && o.AgentFailed > 0:
		add("agent", "warning", target, "agent_both", figures{"undetermined": o.AgentUndetermined, "failed": o.AgentFailed})
	case o.AgentUndetermined > 0:
		add("agent", "warning", target, "agent_undetermined", figures{"count": o.AgentUndetermined})
	case o.AgentFailed > 0:
		add("agent", "warning", target, "agent_failed", figures{"count": o.AgentFailed})
	}
}
