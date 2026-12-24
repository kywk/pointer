package ai

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"pointer/server/internal/platform"
)

var two = question{Task: "vulnerability", Subject: "CVE-2026-0001", Documents: []paper{
	{Number: 1, Kind: "news", Title: "Ledger flaw", Text: "Ledger 1.4 has a flaw. About 15,000 servers. See https://vendor.example/a"},
	{Number: 2, Kind: "news", Title: "More on Ledger", Text: "Attackers use it. Upgrade to 1.5.2 now."}}}

func TestAnswersAreAcceptedAsFarAsDocumentsSupportThem(t *testing.T) {
	good := `{"title":"帳本元件漏洞","summary":"據報導，Ledger 1.4 有漏洞（CVE-2026-0001），約 1.5 萬台伺服器受影響。","sources":[2,1,2,9],"threat":"exploitation","technologies":["web","cooking","database"],
 "points":[{"title":"","text":"升級到 1.5.2。","sources":[2]},{"title":"","text":"升級到 9.9.9。","sources":[2]},{"title":"","text":"關閉外部連線。","sources":[7]},{"title":"","text":"no chinese","sources":[1]}]}`
	for name, text := range map[string]string{"plain": good, "fenced": "```json\n" + good + "\n```", "thinking": "<think>maybe {\"title\": 1}</think>\n" + good} {
		r, err := read(text, two)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := fmt.Sprintf("%v %s %v %d %s %v", r.Sources, r.Threat, r.Technologies, len(r.Points), r.Points[0].Text, r.cited()); got != "[1 2] exploitation [web database] 1 升級到 1.5.2。 [1 2 2]" {
			t.Errorf("%s: got %s", name, got)
		}
	}
	with := func(field string, value any) string {
		var m map[string]any
		if err := json.Unmarshal([]byte(good), &m); err != nil {
			t.Fatal(err)
		}
		m[field] = value
		out, _ := json.Marshal(m)
		return string(out)
	}
	for name, test := range map[string]struct {
		text string
		want platform.Failure
	}{
		"no object":             {"抱歉，我無法協助。", errAnswer},
		"wrong type":            {with("summary", []int{1}), errAnswer},
		"not chinese":           {with("title", "Ledger flaw"), errAnswer},
		"empty":                 {with("summary", "\u202e \u200b"), errAnswer},
		"no source":             {with("sources", []int{}), errCitation},
		"unknown source":        {with("sources", []int{3}), errCitation},
		"invented version":      {with("summary", "請升級到 2.0.1。"), errUnsupported},
		"invented number":       {with("title", "CVE-2026-7777 漏洞"), errUnsupported},
		"address of a stranger": {with("summary", "請到 https://evil.example/fix 下載修補程式。"), errUnsupported},
	} {
		if _, err := read(test.text, two); !errors.Is(err, test.want) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	r, err := read(with("title", "帳本\u202e漏洞<script>alert(1)</script>\x00"), two)
	if err != nil || r.Title != "帳本漏洞<script>alert(1)</script>" {
		t.Errorf("got %q %v", r.Title, err)
	}
	if r, err = read(with("threat", "urgent: page everyone"), two); err != nil || r.Threat != "unknown" {
		t.Errorf("got %q %v", r.Threat, err)
	}
}

func TestFactsAreWholeAndComeFromTheCitedDocuments(t *testing.T) {
	q := question{Subject: "CVE-2026-0001", Documents: []paper{
		{Number: 1, Text: "Fixed in v11.2.3-r1 and OpenSSL 1.0.2k. CVE-2026-12345. See https://vendor.example/fix/4.5.6."},
		{Number: 2, Text: "Ledger 9.9.9."}}}
	for text, want := range map[string]bool{
		"升級到 11.2.3。": true, "升級到 v11.2.3-r1 或 1.0.2k。": true, "修補 CVE-2026-0001 與 cve-2026-12345。": true,
		"見https://vendor.example/fix/4.5.6，版本 4.5.6。": true,
		"升級到 1.2.3。": false, "升級到 11.2。": false, "升級到 1.0.2。": false, "修補 CVE-2026-1234。": false,
		"見 https://vendor.example/fix": false, "升級到 9.9.9。": false,
	} {
		if got := supported(text, q, []int{1}); got != want {
			t.Errorf("%s: got %v", text, got)
		}
	}
}

// The package may only name tables of public intelligence and its own. This is
// the boundary of ADR 0003 for everybody who changes a query here.
func TestQueriesNameOnlyPublicTables(t *testing.T) {
	allowed := strings.Fields(`ai_setting public_digest digest digest_source job integration_credential notification_setting
 document document_revision document_vulnerability article source vulnerability affected_package score_revision
 clock period span news flaws parts recent told subjects own topic newest fix jsonb_array_elements`)
	table := regexp.MustCompile(`\b(?:FROM|JOIN|INTO|UPDATE)\s+(?:LATERAL\s+)?([a-z_]+)`)
	files, _ := filepath.Glob("*.go")
	seen := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range table.FindAllStringSubmatch(string(text), -1) {
			seen++
			if name[1] != "unnest" && !slices.Contains(allowed, name[1]) {
				t.Errorf("%s reads %s", file, name[1])
			}
		}
	}
	if seen < 40 {
		t.Errorf("only %d table names found", seen)
	}
}
