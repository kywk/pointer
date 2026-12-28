package surface

import (
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"pointer/server/internal/platform"
)

// Citation identifies one public document revision supporting an extracted surface.
type Citation struct {
	DocumentID int64  `json:"documentId"`
	RevisionID int64  `json:"revisionId"`
	Number     int    `json:"number"`
	Title      string `json:"title"`
	URL        string `json:"url"`
	Source     string `json:"source"`
	Trust      string `json:"trust"`
}

type validatedSurface struct {
	PackageKey         string
	Status             string
	Summary            string
	AffectedModules    []string
	AffectedSymbols    []string
	RequiredConditions string
	Confidence         *float64
	Sources            []int
}

type rawResponse struct {
	Surfaces []struct {
		PackageKey         string   `json:"packageKey"`
		Insufficient       bool     `json:"insufficient"`
		Summary            string   `json:"summary"`
		AffectedModules    []string `json:"affectedModules"`
		AffectedSymbols    []string `json:"affectedSymbols"`
		RequiredConditions string   `json:"requiredConditions"`
		Confidence         *float64 `json:"confidence"`
		Sources            []int    `json:"sources"`
	} `json:"surfaces"`
}

var (
	fact       = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}|https?://[^\s"'<>\\\p{Han}，。；：、？！（）「」『』【】]+|\d+(?:\.\d+)+(?-i:[a-z]{1,2}\b)?`)
	amount     = regexp.MustCompile(`^\s*[萬億兆%％]`)
	identToken = regexp.MustCompile(`[A-Za-z0-9_]+`)
)

var (
	errAnswer      = platform.Failure{Code: "ai_format"}
	errCitation    = platform.Failure{Code: "ai_citation"}
	errUnsupported = platform.Failure{Code: "ai_unsupported"}
)

const (
	maxSurfaceItems = 20
	maxItemChars    = 200
)

func read(text string, q question) ([]validatedSurface, []int, error) {
	if i := strings.LastIndex(text, "</think>"); i >= 0 {
		text = text[i:]
	}
	i := strings.IndexByte(text, '{')
	var raw rawResponse
	if i < 0 || json.NewDecoder(strings.NewReader(text[i:])).Decode(&raw) != nil {
		return nil, nil, errAnswer
	}
	if len(raw.Surfaces) == 0 {
		return nil, nil, errAnswer
	}
	allowedPkgs := map[string]bool{"": true}
	for _, p := range q.Packages {
		allowedPkgs[p.PackageKey] = true
	}
	out := make([]validatedSurface, 0, len(raw.Surfaces))
	seenPkg := map[string]bool{}
	allCited := []int{}
	for _, item := range raw.Surfaces {
		pkgKey := plain(item.PackageKey, 300)
		if !allowedPkgs[pkgKey] || seenPkg[pkgKey] {
			continue
		}
		seenPkg[pkgKey] = true
		sources := known(item.Sources, len(q.Documents))
		var conf *float64
		if item.Confidence != nil && !math.IsNaN(*item.Confidence) && *item.Confidence >= 0 && *item.Confidence <= 1 {
			v := math.Round(*item.Confidence*100) / 100
			conf = &v
		}
		if item.Insufficient {
			out = append(out, validatedSurface{
				PackageKey:      pkgKey,
				Status:          "insufficient",
				AffectedModules: []string{},
				AffectedSymbols: []string{},
				Confidence:      conf,
				Sources:         sources,
			})
			allCited = append(allCited, sources...)
			continue
		}
		if len(sources) == 0 {
			return nil, nil, errCitation
		}
		summary := plain(item.Summary, 1000)
		conditions := plain(item.RequiredConditions, 1000)
		if !chinese(summary) {
			return nil, nil, errAnswer
		}
		if !supported(summary, q, sources) || !supported(conditions, q, sources) {
			return nil, nil, errUnsupported
		}
		citedLower := citedTextLower(q, sources)
		modules := filterGrounded(item.AffectedModules, citedLower)
		symbols := filterGrounded(item.AffectedSymbols, citedLower)
		status := "ready"
		if len(modules) == 0 && len(symbols) == 0 && conditions == "" {
			status = "insufficient"
			summary = ""
		}
		out = append(out, validatedSurface{
			PackageKey:         pkgKey,
			Status:             status,
			Summary:            summary,
			AffectedModules:    modules,
			AffectedSymbols:    symbols,
			RequiredConditions: conditions,
			Confidence:         conf,
			Sources:            sources,
		})
		allCited = append(allCited, sources...)
	}
	if len(out) == 0 {
		return nil, nil, errUnsupported
	}
	slices.Sort(allCited)
	allCited = slices.Compact(allCited)
	return out, allCited, nil
}

func citedTextLower(q question, cited []int) string {
	var b strings.Builder
	b.WriteString(strings.ToLower(q.Subject))
	for _, p := range q.Packages {
		b.WriteByte('\n')
		b.WriteString(strings.ToLower(p.PackageKey))
		b.WriteByte('\n')
		b.WriteString(strings.ToLower(p.Name))
	}
	for _, d := range q.Documents {
		if !slices.Contains(cited, d.Number) {
			continue
		}
		b.WriteByte('\n')
		b.WriteString(strings.ToLower(d.Title))
		b.WriteByte('\n')
		b.WriteString(strings.ToLower(d.Text))
		for _, e := range d.extra {
			b.WriteByte('\n')
			b.WriteString(strings.ToLower(e))
		}
	}
	return b.String()
}

func filterGrounded(items []string, citedLower string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, raw := range items {
		s := plain(raw, maxItemChars)
		if s == "" || seen[s] {
			continue
		}
		if !groundedItem(s, citedLower) {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) >= maxSurfaceItems {
			break
		}
	}
	slices.Sort(out)
	return out
}

func groundedItem(item, citedLower string) bool {
	s := strings.TrimSpace(strings.TrimSuffix(item, "()"))
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	if len([]rune(lower)) >= 2 && strings.Contains(citedLower, lower) {
		return true
	}
	tokens := identToken.FindAllString(lower, -1)
	checked := 0
	for _, tok := range tokens {
		if len(tok) < 3 {
			continue
		}
		if !strings.Contains(citedLower, tok) {
			return false
		}
		checked++
	}
	return checked > 0
}

func supported(s string, q question, cited []int) bool {
	if s == "" {
		return true
	}
	basis := []string{q.Subject}
	for _, p := range q.Documents {
		if !slices.Contains(cited, p.Number) {
			continue
		}
		basis = append(basis, p.Title, p.Text)
		basis = append(basis, p.extra...)
	}
	stated := map[string]bool{}
	for _, text := range basis {
		for _, f := range fact.FindAllString(text, -1) {
			stated[token(f)] = true
			if _, rest, ok := strings.Cut(f, "://"); ok {
				for _, inner := range fact.FindAllString(rest, -1) {
					stated[token(inner)] = true
				}
			}
		}
	}
	for _, at := range fact.FindAllStringIndex(s, -1) {
		if !stated[token(s[at[0]:at[1]])] && !amount.MatchString(s[at[1]:]) {
			return false
		}
	}
	return true
}

func token(f string) string {
	return strings.ToLower(strings.TrimRight(f, `.,;:!?/)]}`))
}

func known(numbers []int, count int) []int {
	numbers = slices.DeleteFunc(slices.Clone(numbers), func(n int) bool { return n < 1 || n > count })
	slices.Sort(numbers)
	return slices.Compact(numbers)
}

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
