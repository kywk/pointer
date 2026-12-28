package reachability

import (
	"strings"
	"testing"
	"time"
)

func TestEvaluateVEXDecision(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name           string
		row            vexRow
		wantOpenVEX    string
		wantOpenJust   string
		wantCDXState   string
		wantCDXJust    string
		wantCDXAffStat string
		wantDetailSub  string
	}{
		{
			name: "human override used takes highest precedence",
			row: vexRow{
				BuildName:          "pay-api",
				BuildVersion:       "1.2.0",
				ComponentName:      "openssl",
				ComponentVersion:   "3.0.1",
				Verdict:            "confirmed",
				CUReviewConclusion: "used",
				CUReviewerName:     "Alice",
				CUReviewedAt:       &now,
				CUReviewNote:       "Verified call in TLS handshake",
			},
			wantOpenVEX:    "affected",
			wantCDXState:   "exploitable",
			wantCDXAffStat: "affected",
			wantDetailSub:  "human-confirmed stage-2 code usage by Alice",
		},
		{
			name: "human confirmed not_used exclude with full attribution emits not_affected",
			row: vexRow{
				BuildName:          "pay-api",
				BuildVersion:       "1.2.0",
				ComponentName:      "log4j",
				ComponentVersion:   "2.14.1",
				Verdict:            "confirmed",
				CUVerdict:          "not_used",
				CUReviewConclusion: "not_used",
				CUReviewAction:     "exclude",
				CUReviewerName:     "Bob",
				CUReviewedAt:       &now,
				CUReviewNote:       "JNDI lookup disabled and unreachable",
			},
			wantOpenVEX:    "not_affected",
			wantOpenJust:   "vulnerable_code_not_present",
			wantCDXState:   "not_affected",
			wantCDXJust:    "code_not_reachable",
			wantCDXAffStat: "unaffected",
			wantDetailSub:  "human-confirmed stage-2 code usage exclusion by Bob",
		},
		{
			name: "human not_used exclude missing note stays affected",
			row: vexRow{
				BuildName:          "pay-api",
				ComponentName:      "log4j",
				Verdict:            "confirmed",
				CUVerdict:          "not_used",
				CUReviewConclusion: "not_used",
				CUReviewAction:     "exclude",
				CUReviewerName:     "Bob",
				CUReviewedAt:       &now,
				CUReviewNote:       "",
			},
			wantOpenVEX:    "affected",
			wantCDXState:   "exploitable",
			wantCDXAffStat: "affected",
			wantDetailSub:  "awaiting human confirmation",
		},
		{
			name: "stage-1 not_affected reviewed emits not_affected with code_not_present",
			row: vexRow{
				BuildName:      "pay-api",
				ComponentName:  "curl",
				Verdict:        "not_affected",
				Reason:         "reviewed",
				S1ReviewerName: "Carol",
				S1ReviewedAt:   &now,
				S1Rationale:    "Not compiled with affected protocol",
			},
			wantOpenVEX:    "not_affected",
			wantOpenJust:   "vulnerable_code_not_present",
			wantCDXState:   "not_affected",
			wantCDXJust:    "code_not_present",
			wantCDXAffStat: "unaffected",
			wantDetailSub:  "stage-1 human applicability review (not_affected) by Carol",
		},
		{
			name: "stage-1 deterministic not_affected",
			row: vexRow{
				BuildName:     "pay-api",
				ComponentName: "curl",
				Verdict:       "not_affected",
				Reason:        "version_unaffected",
			},
			wantOpenVEX:    "not_affected",
			wantOpenJust:   "vulnerable_code_not_present",
			wantCDXState:   "not_affected",
			wantCDXJust:    "code_not_present",
			wantCDXAffStat: "unaffected",
			wantDetailSub:  "stage-1 deterministic assessment determined not_affected",
		},
		{
			name: "stage-2 not_used downgrade stays affected",
			row: vexRow{
				BuildName:          "pay-api",
				ComponentName:      "guava",
				Verdict:            "confirmed",
				CUVerdict:          "not_used",
				CUReviewConclusion: "not_used",
				CUReviewAction:     "downgrade",
				CUReviewerName:     "Dave",
				CUReviewedAt:       &now,
				CUReviewNote:       "Keep watching until next sprint",
			},
			wantOpenVEX:    "affected",
			wantCDXState:   "exploitable",
			wantCDXAffStat: "affected",
			wantDetailSub:  "downgrade watch",
		},
		{
			name: "AI not_used without human review stays affected",
			row: vexRow{
				BuildName:     "pay-api",
				ComponentName: "guava",
				Verdict:       "confirmed",
				CUVerdict:     "not_used",
			},
			wantOpenVEX:    "affected",
			wantCDXState:   "exploitable",
			wantCDXAffStat: "affected",
			wantDetailSub:  "awaiting human confirmation",
		},
		{
			name: "stage-2 undetermined with failure reason stays affected",
			row: vexRow{
				BuildName:       "pay-api",
				ComponentName:   "guava",
				Verdict:         "confirmed",
				CUVerdict:       "undetermined",
				CUFailureReason: "missing_coordinates",
			},
			wantOpenVEX:    "affected",
			wantCDXState:   "exploitable",
			wantCDXAffStat: "affected",
			wantDetailSub:  "missing_coordinates",
		},
		{
			name: "stage-1 suspected emits under_investigation",
			row: vexRow{
				BuildName:     "pay-api",
				ComponentName: "openssl",
				Verdict:       "suspected",
				Reason:        "unlisted_version",
			},
			wantOpenVEX:    "under_investigation",
			wantCDXState:   "in_triage",
			wantCDXAffStat: "unknown",
			wantDetailSub:  "unlisted_version",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateVEXDecision(tc.row)
			if got.openVexStatus != tc.wantOpenVEX {
				t.Errorf("openVexStatus = %q, want %q", got.openVexStatus, tc.wantOpenVEX)
			}
			if got.openVexJustification != tc.wantOpenJust {
				t.Errorf("openVexJustification = %q, want %q", got.openVexJustification, tc.wantOpenJust)
			}
			if got.cdxState != tc.wantCDXState {
				t.Errorf("cdxState = %q, want %q", got.cdxState, tc.wantCDXState)
			}
			if got.cdxJustification != tc.wantCDXJust {
				t.Errorf("cdxJustification = %q, want %q", got.cdxJustification, tc.wantCDXJust)
			}
			if got.cdxAffectedStatus != tc.wantCDXAffStat {
				t.Errorf("cdxAffectedStatus = %q, want %q", got.cdxAffectedStatus, tc.wantCDXAffStat)
			}
			if !strings.Contains(got.detail, tc.wantDetailSub) {
				t.Errorf("detail = %q, want substring %q", got.detail, tc.wantDetailSub)
			}
		})
	}
}

func TestVEXHelpers(t *testing.T) {
	if got := vulnIRI("CVE-2026-1234"); got != "https://www.cve.org/CVERecord?id=CVE-2026-1234" {
		t.Fatalf("vulnIRI CVE = %q", got)
	}
	if got := vulnIRI("GHSA-xxxx-yyyy-zzzz"); got != "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz" {
		t.Fatalf("vulnIRI GHSA = %q", got)
	}
	if got := vulnIRI("GO-2026-0001"); got != "https://osv.dev/vulnerability/GO-2026-0001" {
		t.Fatalf("vulnIRI OSV = %q", got)
	}

	for _, tc := range []struct {
		score float64
		want  string
	}{
		{9.8, "critical"},
		{9.0, "critical"},
		{8.9, "high"},
		{7.0, "high"},
		{6.9, "medium"},
		{4.0, "medium"},
		{3.9, "low"},
		{0.1, "low"},
	} {
		if got := cdxSeverity(tc.score); got != tc.want {
			t.Errorf("cdxSeverity(%.1f) = %q, want %q", tc.score, got, tc.want)
		}
	}

	for _, tc := range []struct{ in, want string }{
		{"2.0", "CVSSv2"},
		{"3.0", "CVSSv3"},
		{"3.1", "CVSSv31"},
		{"4.0", "CVSSv4"},
		{"unknown", "other"},
	} {
		if got := cdxCVSSMethod(tc.in); got != tc.want {
			t.Errorf("cdxCVSSMethod(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	raw, err := marshalCleanJSON(map[string]string{"url": "https://a.example/x?a=1&b=2"})
	if err != nil {
		t.Fatalf("marshalCleanJSON: %v", err)
	}
	if strings.Contains(string(raw), `\u0026`) {
		t.Fatalf("expected unescaped ampersand, got %s", raw)
	}
}

func TestNormalizeRepoURLAndPackageCoord(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"   ", ""},
		{"HTTPS://GitHub.COM/Org/Repo.git/", "https://github.com/Org/Repo"},
		{"https://github.com/org/repo.git?ref=main#readme", "https://github.com/org/repo"},
		{"git@GitLab.COM:team/service.git/", "git@gitlab.com:team/service"},
		{"custom/path///", "custom/path"},
	} {
		if got := normalizeRepoURL(tc.in); got != tc.want {
			t.Errorf("normalizeRepoURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	if got := packageCoord("pkg:npm/lodash", "npm/lodash", "", "lodash", "4.17.20"); got != "pkg:npm/lodash@4.17.20" {
		t.Errorf("packageCoord purl = %q", got)
	}
	if got := packageCoord("", "", "cpe/openssl", "openssl", ""); got != "cpe/openssl" {
		t.Errorf("packageCoord fallback = %q", got)
	}
}
