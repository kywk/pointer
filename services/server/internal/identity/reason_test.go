package identity

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The code, status and sentence were published before the reasons existed.
func TestReasonsAddToTheRefusal(t *testing.T) {
	builds := map[string]any{"builds": []string{"b1", "b2"}}
	count := map[string]any{"count": 2}
	for name, x := range map[string]struct {
		reason  Reason
		params  map[string]any
		status  int
		code    string
		message string
		sent    string
	}{
		"service_open_alerts":      {serviceOpenAlerts, count, 409, "open_alerts", "服務仍有 2 筆未結告警，請先處理並結案。", `{"count":2}`},
		"service_in_production":    {serviceInProduction, builds, 409, "still_deployed", "正式環境仍可能運行建置 b1、b2，請先以完整部署快照確認已停止運行。", `{"builds":["b1","b2"]}`},
		"project_active_services":  {projectActiveServices, count, 409, "active_services", "專案仍有 2 個啟用中的服務，請先停用。", `{"count":2}`},
		"team_active_projects":     {teamActiveProjects, count, 409, "active_projects", "團隊仍有 2 個啟用中的專案，請先移轉或停用。", `{"count":2}`},
		"team_active_services":     {teamActiveServices, count, 409, "active_services", "團隊仍有 2 個啟用中的服務，請先移轉或停用。", `{"count":2}`},
		"build_running":            {BuildRunning, nil, 409, "still_deployed", "部署紀錄顯示此建置仍在運行，請先更新部署紀錄。", ""},
		"common_words_only":        {CommonWordsOnly, map[string]any{"value": "the {value}"}, 422, "too_common", "「the {value}」只含過於常見的字，請換一個關鍵字。", `{"value":"the {value}"}`},
		"alert_action_unavailable": {ActionUnavailable, nil, 409, "wrong_state", "目前狀態不能執行這項操作，請重新載入。", ""},
		"risk_request_unavailable": {RiskRequestUnavailable, nil, 409, "wrong_state", "處理中或重新審查的告警才能申請接受風險。", ""},
		"confirmation_unavailable": {ConfirmationUnavailable, nil, 409, "wrong_state", "只有目前有效的確認命中判定可進行人工確認。", ""},
		"analysis_required":        {AnalysisRequired, nil, 409, "wrong_state", "須先完成程式碼使用分析，才能確認未使用。", ""},
		"analysis_unavailable":     {AnalysisUnavailable, nil, 409, "wrong_state", "只有目前有效的確認命中判定可進行程式碼使用分析。", ""},
		"expiry_out_of_range":      {ExpiryOutOfRange, nil, 422, "term", "到期時間須晚於現在，最長一年。", ""},
		"request_expired":          {RequestExpired, nil, 409, "term", "申請的期限已過，請重新申請。", ""},
	} {
		status, body := answer(x.reason.With(x.params))
		if status != x.status || body["code"] != x.code || body["message"] != x.message || body["reason"] != name {
			t.Errorf("%s: %d %v", name, status, body)
		}
		sent := ""
		if body["params"] != nil {
			text, _ := json.Marshal(body["params"])
			sent = string(text)
		}
		if sent != x.sent {
			t.Errorf("%s: params %s, want %s", name, sent, x.sent)
		}
	}
	for _, err := range []error{unauthorized, Missing, errors.New("internal detail")} {
		if _, body := answer(err); len(body) != 3 {
			t.Errorf("%v tells more than before: %v", err, body)
		}
	}
}

// answer sends an error through a real route.
func answer(err error) (int, map[string]any) {
	mux := http.NewServeMux()
	(&Server{}).route(mux, "GET", "x", "slow", 1, time.Second, func(*Call) (any, error) { return nil, err })
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/x", nil))
	var body map[string]any
	json.Unmarshal(w.Body.Bytes(), &body)
	return w.Code, body
}
