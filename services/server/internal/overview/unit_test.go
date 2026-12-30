package overview

import (
	"encoding/json"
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
