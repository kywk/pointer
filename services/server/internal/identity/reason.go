package identity

import "pointer/server/internal/platform"

// Reason is one cause of a refusal. Its code can stand for several causes, so
// the name tells them apart and never changes. The message may name figures as
// {count}. Those are the only parameters a caller receives.
type Reason struct {
	Status              int
	Code, Name, Message string
}

var (
	serviceOpenAlerts       = Reason{409, "open_alerts", "service_open_alerts", "服務仍有 {count} 筆未結告警，請先處理並結案。"}
	serviceInProduction     = Reason{409, "still_deployed", "service_in_production", "正式環境仍可能運行建置 {builds}，請先以完整部署快照確認已停止運行。"}
	projectActiveServices   = Reason{409, "active_services", "project_active_services", "專案仍有 {count} 個啟用中的服務，請先停用。"}
	teamActiveProjects      = Reason{409, "active_projects", "team_active_projects", "團隊仍有 {count} 個啟用中的專案，請先移轉或停用。"}
	teamActiveServices      = Reason{409, "active_services", "team_active_services", "團隊仍有 {count} 個啟用中的服務，請先移轉或停用。"}
	BuildRunning            = Reason{409, "still_deployed", "build_running", "部署紀錄顯示此建置仍在運行，請先更新部署紀錄。"}
	CommonWordsOnly         = Reason{422, "too_common", "common_words_only", "「{value}」只含過於常見的字，請換一個關鍵字。"}
	ActionUnavailable       = Reason{409, "wrong_state", "alert_action_unavailable", "目前狀態不能執行這項操作，請重新載入。"}
	RiskRequestUnavailable  = Reason{409, "wrong_state", "risk_request_unavailable", "處理中或重新審查的告警才能申請接受風險。"}
	ConfirmationUnavailable = Reason{409, "wrong_state", "confirmation_unavailable", "只有目前有效的確認命中判定可進行人工確認。"}
	AnalysisRequired        = Reason{409, "wrong_state", "analysis_required", "須先完成程式碼使用分析，才能確認未使用。"}
	AnalysisUnavailable     = Reason{409, "wrong_state", "analysis_unavailable", "只有目前有效的確認命中判定可進行程式碼使用分析。"}
	ExpiryOutOfRange        = Reason{422, "term", "expiry_out_of_range", "到期時間須晚於現在，最長一年。"}
	RequestExpired          = Reason{409, "term", "request_expired", "申請的期限已過，請重新申請。"}
)

// refusal is a Problem that also tells its reason.
type refusal struct {
	Problem
	reason string
	params map[string]any
}

func (r refusal) Unwrap() error { return r.Problem }

// With fills in the message. Name nothing here that the message does not.
func (r Reason) With(params map[string]any) error {
	return refusal{Problem{r.Status, r.Code, platform.Fill(r.Message, params)}, r.Name, params}
}
