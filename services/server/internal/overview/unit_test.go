package overview

import "testing"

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
