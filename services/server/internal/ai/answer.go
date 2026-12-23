package ai

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"pointer/server/internal/platform"
)

type point struct {
	Title   string `json:"title"`
	Text    string `json:"text"`
	Sources []int  `json:"sources"`
}

type answer struct {
	Title, Summary, Threat string
	Technologies           []string
	Sources                []int
	Points                 []point
}

var (
	threats = []string{"exploitation", "ransomware", "malware", "supply_chain", "breach", "phishing", "vulnerability", "update", "other", "unknown"}
	// The same categories that watchlists offer.
	technologies = []string{"operating_system", "network", "web", "runtime", "database", "cloud", "browser", "identity", "collaboration", "supply_chain"}
	// What a reader would act on: versions, numbers of vulnerabilities, addresses.
	fact   = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}|https?://[^\s"'<>，。；、）」]+|\d+(?:\.\d+)+`)
	amount = regexp.MustCompile(`^\s*[萬億兆%％]`)
)

// A model answers differently next time, so these failures are tried again.
var (
	errAnswer      = platform.Failure{Code: "ai_format"}
	errCitation    = platform.Failure{Code: "ai_citation"}
	errUnsupported = platform.Failure{Code: "ai_unsupported"}
)

// read accepts an answer only as far as the documents support it. Whatever a
// document made the model write, the result is plain text with known labels
// that points to documents Pointer itself has sent.
func read(text string, q question) (r answer, err error) {
	// Some models think aloud first.
	if i := strings.LastIndex(text, "</think>"); i >= 0 {
		text = text[i:]
	}
	i := strings.IndexByte(text, '{')
	if i < 0 || json.NewDecoder(strings.NewReader(text[i:])).Decode(&r) != nil {
		return r, errAnswer
	}
	r.Title, r.Summary, r.Sources = plain(r.Title, 200), plain(r.Summary, 2000), known(r.Sources, len(q.Documents))
	if !chinese(r.Title) || !chinese(r.Summary) {
		return r, errAnswer
	}
	if len(r.Sources) == 0 {
		return r, errCitation
	}
	basis, err := json.Marshal(q)
	if err != nil {
		return r, err
	}
	supported := func(s string) bool {
		for _, at := range fact.FindAllStringIndex(s, -1) {
			if !strings.Contains(strings.ToLower(string(basis)), strings.ToLower(s[at[0]:at[1]])) && !amount.MatchString(s[at[1]:]) {
				return false
			}
		}
		return true
	}
	if !supported(r.Title) || !supported(r.Summary) {
		return r, errUnsupported
	}
	points := []point{}
	for _, p := range r.Points {
		p.Title, p.Text, p.Sources = plain(p.Title, 200), plain(p.Text, 800), known(p.Sources, len(q.Documents))
		// Advice without a source, or with a version that no source names, is dropped.
		if chinese(p.Text) && len(p.Sources) > 0 && supported(p.Title) && supported(p.Text) && len(points) < 8 {
			points = append(points, p)
		}
	}
	r.Points = points
	if !slices.Contains(threats, r.Threat) {
		r.Threat = "unknown"
	}
	labels := []string{}
	for _, name := range technologies {
		if slices.Contains(r.Technologies, name) {
			labels = append(labels, name)
		}
	}
	r.Technologies = labels
	return r, nil
}

func (r answer) cited() []int {
	all := slices.Clone(r.Sources)
	for _, p := range r.Points {
		all = append(all, p.Sources...)
	}
	return all
}

func known(numbers []int, count int) []int {
	numbers = slices.DeleteFunc(slices.Clone(numbers), func(n int) bool { return n < 1 || n > count })
	slices.Sort(numbers)
	return slices.Compact(numbers)
}

// plain keeps line breaks and removes characters that reorder or hide text.
func plain(s string, room int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n':
			return r
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar:
			return -1
		}
		return r
	}, s)
	return shorten(strings.TrimSpace(s), room)
}

func chinese(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.Is(unicode.Han, r) })
}
