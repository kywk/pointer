package overview

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLaterVersion(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		fix   string
		known string
		want  bool
	}{
		{"first valid semver", "npm/lodash", "4.17.21", "", true},
		{"newer semver replaces older", "npm/lodash", "4.17.22", "4.17.21", true},
		{"older semver rejected", "npm/lodash", "4.17.20", "4.17.21", false},
		{"equal semver rejected", "npm/lodash", "4.17.21", "4.17.21", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := later(tc.key, tc.fix, tc.known); got != tc.want {
				t.Errorf("later(%q, %q, %q) = %v, want %v", tc.key, tc.fix, tc.known, got, tc.want)
			}
		})
	}
}

func TestIssuesCarryCodesAndTheFiguresOfTheirSentence(t *testing.T) {
	late := []json.RawMessage{json.RawMessage("{}")}
	for _, x := range []struct {
		stock               stock
		feeds               feeds
		undetermined, fails int
		want                string
	}{
		{stock{Comparison: "failed", Incomplete: 2}, feeds{Enabled: 1, Failing: 3, Overdue: late}, 4, 5, `[
{"kind":"comparison","severity":"critical","code":"comparison_failed","message":"風險比對失敗，目前的判定可能不完整，系統會自動重試。","target":"/services"},
{"kind":"inventory","severity":"warning","code":"inventory_gaps","params":{"count":2},"message":"有 2 個服務的軟體清冊存在涵蓋缺口。","target":"/services"},
{"kind":"source","severity":"critical","code":"source_failing","params":{"count":3},"message":"有 3 個公開情資來源同步失敗。","target":"/sources"},
{"kind":"source","severity":"warning","code":"source_overdue","params":{"count":1},"message":"有 1 個公開情資來源逾期未更新。","target":"/sources"},
{"kind":"agent","severity":"warning","code":"agent_both","params":{"failed":5,"undetermined":4},"message":"有 4 筆程式碼使用分析無法判定，且近 24 小時有 5 筆分析工作失敗或逾時。","target":"/assessments?codeUsage=undetermined"}]`},
		{stock{Comparison: "missing"}, feeds{}, 4, 0, `[
{"kind":"comparison","severity":"warning","code":"comparison_missing","message":"尚未匯入軟體清冊，沒有告警不代表安全。","target":"/services"},
{"kind":"source","severity":"warning","code":"source_none","message":"尚未啟用公開情資來源，且未匯入離線情資包。","target":"/sources"},
{"kind":"agent","severity":"warning","code":"agent_undetermined","params":{"count":4},"message":"有 4 筆程式碼使用分析無法判定，請檢查原始碼座標或重試分析。","target":"/assessments?codeUsage=undetermined"}]`},
		{stock{Comparison: "pending"}, feeds{Offline: 1}, 0, 5, `[
{"kind":"comparison","severity":"warning","code":"comparison_pending","message":"清冊比對中，部分服務的風險尚未評估完成。","target":"/services"},
{"kind":"agent","severity":"warning","code":"agent_failed","params":{"count":5},"message":"近 24 小時有 5 筆程式碼使用分析失敗或逾時。","target":"/assessments?codeUsage=undetermined"}]`},
	} {
		o := condition{AgentUndetermined: x.undetermined, AgentFailed: x.fails}
		o.judge(x.stock, x.feeds)
		got, err := json.Marshal(o.Issues)
		if err != nil {
			t.Fatal(err)
		}
		if want := strings.ReplaceAll(x.want, "\n", ""); string(got) != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
}

func TestConditionNamesEveryDoubtAndTakesTheWorst(t *testing.T) {
	late := []json.RawMessage{json.RawMessage("{}")}
	for name, x := range map[string]struct {
		stock               stock
		feeds               feeds
		undetermined, fails int
		status              string
		kinds               []string
	}{
		"nothing to doubt":        {stock{Comparison: "done"}, feeds{Enabled: 1}, 0, 0, "healthy", nil},
		"offline data is enough":  {stock{Comparison: "done"}, feeds{Offline: 1}, 0, 0, "healthy", nil},
		"no public data at all":   {stock{Comparison: "done"}, feeds{}, 0, 0, "warning", []string{"source"}},
		"comparison is running":   {stock{Comparison: "pending"}, feeds{Enabled: 1}, 0, 0, "warning", []string{"comparison"}},
		"comparison failed":       {stock{Comparison: "failed", Incomplete: 2}, feeds{Enabled: 1}, 0, 0, "critical", []string{"comparison", "inventory"}},
		"a later warning is less": {stock{Comparison: "missing"}, feeds{Enabled: 1, Failing: 1, Overdue: late}, 1, 1, "critical", []string{"comparison", "source", "source", "agent"}},
		"analysis failed":         {stock{Comparison: "done"}, feeds{Enabled: 1}, 0, 3, "warning", []string{"agent"}},
	} {
		o := condition{AgentUndetermined: x.undetermined, AgentFailed: x.fails}
		o.judge(x.stock, x.feeds)
		if o.Status != x.status || len(o.Issues) != len(x.kinds) {
			t.Errorf("%s: %+v", name, o)
			continue
		}
		for i, kind := range x.kinds {
			if o.Issues[i].Kind != kind || o.Issues[i].Message == "" || o.Issues[i].Target == "" {
				t.Errorf("%s: issue %d is %+v", name, i, o.Issues[i])
			}
		}
	}
}
