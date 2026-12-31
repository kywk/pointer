// Package matching decides whether advisories apply to inventories. It runs
// inside the company and keeps the evidence for every judgement.
package matching

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strings"

	"pointer/server/internal/alerts"
	"pointer/server/internal/coordinate"
)

// ruleVersion changes with the judgement rules, which makes later runs record
// new judgements instead of silently keeping those of older rules.
const ruleVersion = 4

const (
	confirmed    = "confirmed"
	suspected    = "suspected"
	notAffected  = "not_affected"
	undetermined = "undetermined"
)

type component struct {
	ID, Revision, Service      int64
	Category, Kind, Name       string
	Identity, Package, Product string
	Release, Version           string
}

// statement is what one advisory revision says about one package or product.
type statement struct {
	Document, Revision int64
	Trust, URL         string
	Origins            []string
	Key, Name, Release string
	Otherwise          string
	Conditional        bool
	Spans              []coordinate.Span
}

// score belongs to one advisory revision. Key limits it to a package. Packages
// says whether that advisory lists ecosystem packages at all.
type score struct {
	Document, Revision, ID int64
	Key, CVSS, Origin      string
	Base                   float64
	Packages               bool
}

type evidence struct {
	Role     string           `json:"role"`
	Document int64            `json:"document,omitempty"`
	Revision int64            `json:"revision,omitempty"`
	Package  string           `json:"package,omitempty"`
	Span     *coordinate.Span `json:"span,omitempty"`
	Reason   string           `json:"reason,omitempty"`
	Score    int64            `json:"score,omitempty"`
	Review   int64            `json:"review,omitempty"`
}

type judgement struct {
	Verdict, Reason string
	Disputed        bool
	Urgency         string
	Score           *float64
	KEV             bool
	Evidence        []evidence
	Basis, Digest   []byte
}

// opinion condenses one document's statements about one component.
type opinion struct {
	statement
	role   string
	span   *coordinate.Span
	reason string
}

// Statement roles in the order that decides within one document. An affected
// range counts even when another entry of the same document excludes it.
var ranks = []string{"affected", "unknown", "conditional", "unaffected"}

// judge applies the rules to one component and one vulnerability. It reports
// false when no trusted advisory says anything about the component. The result
// depends only on the current facts, never on their order of arrival.
func judge(c component, statements []statement, scores []score, kev []int64, review func(basis []byte) (int64, string)) (judgement, bool) {
	all, exact := consult(c, statements)
	opinions := withoutRelays(all)
	j := judgement{Urgency: "none"}
	has := map[string]*opinion{}
	var nonUnlistedUnknown *opinion
	for i := range opinions {
		o := &opinions[i]
		j.Evidence = append(j.Evidence, evidence{Role: o.role, Document: o.Document, Revision: o.Revision, Package: o.Key, Span: o.span, Reason: o.reason})
		if has[o.role] == nil {
			has[o.role] = o
		}
		if o.role == "unknown" && o.reason != "unlisted_version" && nonUnlistedUnknown == nil {
			nonUnlistedUnknown = o
		}
	}
	// Both lists are in document order and each document appears once.
	remaining := opinions
	for _, o := range all {
		if len(remaining) > 0 && remaining[0].Document == o.Document {
			remaining = remaining[1:]
			continue
		}
		j.Evidence = append(j.Evidence, evidence{Role: "relay", Document: o.Document, Revision: o.Revision, Package: o.Key})
	}
	switch {
	case has["affected"] == nil && has["conditional"] == nil && nonUnlistedUnknown == nil && (has["unaffected"] == nil && has["unknown"] == nil || !exact):
		// A name alone cannot prove that a component is safe or unlisted-unknown.
		return j, false
	case !exact:
		j.Verdict, j.Reason = suspected, "identity_uncertain"
	case has["affected"] != nil && has["unaffected"] != nil:
		j.Verdict, j.Reason, j.Disputed = suspected, "source_conflict", true
	case has["affected"] != nil:
		j.Verdict, j.Reason = confirmed, "version_in_range"
	case nonUnlistedUnknown != nil:
		j.Verdict, j.Reason = suspected, nonUnlistedUnknown.reason
	case has["conditional"] != nil:
		j.Verdict, j.Reason, j.Disputed = suspected, "platform_condition", has["unaffected"] != nil
	case has["unknown"] != nil:
		j.Verdict, j.Reason = undetermined, "unlisted_version"
	default:
		j.Verdict, j.Reason = notAffected, has["unaffected"].reason
	}
	// A person saw the relays too, so a change in one of them asks again.
	j.Basis = basis(c, j, all)
	if id, conclusion := review(j.Basis); id != 0 {
		j.Verdict, j.Reason, j.Disputed = conclusion, "reviewed", false
		j.Evidence = append(j.Evidence, evidence{Role: "review", Review: id})
	}
	if j.Verdict != notAffected {
		if s := highest(c, scores, all); s != nil {
			j.Score = &s.Base
			j.Evidence = append(j.Evidence, evidence{Role: "score", Document: s.Document, Revision: s.Revision, Score: s.ID})
		}
		if len(kev) > 0 {
			j.KEV = true
			j.Evidence = append(j.Evidence, evidence{Role: "kev", Document: kev[0]})
		}
	}
	if j.Verdict == confirmed {
		j.Urgency = alerts.Urgency(j.Score, j.KEV)
	}
	j.Digest = digest(j)
	return j, true
}

// consult selects the strongest identity that any advisory uses and returns one
// opinion per document. Exact says whether that identity can prove a match.
func consult(c component, statements []statement) ([]opinion, bool) {
	indexed := c.Package != "" && coordinate.Indexed(c.Package)
	for _, tier := range []struct {
		exact bool
		match func(statement) bool
	}{
		{true, func(s statement) bool { return c.Package != "" && s.Key == c.Package }},
		// Generators often guess the CPE of an ecosystem package, and product
		// advisories describe such packages loosely. That is a lead, not proof.
		{!indexed, func(s statement) bool { return c.Product != "" && s.Key == c.Product }},
		{false, func(s statement) bool {
			return c.Package == "" && c.Product == "" && s.Name == strings.ToLower(c.Name)
		}},
	} {
		byDocument := map[int64]opinion{}
		for _, s := range statements {
			if !tier.match(s) {
				continue
			}
			o, applies := read(c, s)
			if old, seen := byDocument[s.Document]; applies && (!seen || stronger(o, old)) {
				byDocument[s.Document] = o
			}
		}
		if len(byDocument) > 0 {
			opinions := make([]opinion, 0, len(byDocument))
			for _, o := range byDocument {
				opinions = append(opinions, o)
			}
			slices.SortFunc(opinions, func(a, b opinion) int { return cmp.Compare(a.Document, b.Document) })
			return opinions, tier.exact
		}
	}
	return nil, false
}

func read(c component, s statement) (opinion, bool) {
	o := opinion{statement: s}
	if s.Release != "" && s.Release != c.Release {
		// Another release of the distribution says nothing about this one.
		o.role, o.reason = "unknown", "missing_release"
		return o, c.Release == ""
	}
	status, span, err := coordinate.Check(s.Key, c.Version, s.Spans, s.Otherwise)
	o.span = span
	switch {
	case c.Version == "":
		o.role, o.reason = "unknown", "missing_version"
	case err != nil:
		o.role, o.reason = "unknown", "incomparable_version"
	case status == coordinate.Affected && s.Conditional:
		o.role = "conditional"
	case status == coordinate.Affected:
		o.role = "affected"
	case status == coordinate.Unaffected && !s.Conditional:
		o.role, o.reason = "unaffected", "version_excluded"
		if span != nil && span.Status == coordinate.Affected {
			o.reason = "version_fixed"
		}
	case status == coordinate.Unknown:
		o.role, o.reason = "unknown", "unlisted_version"
	default:
		return o, false
	}
	return o, true
}

// stronger makes the choice between entries of one document independent of
// their stored order.
func stronger(a, b opinion) bool {
	order := cmp.Compare(slices.Index(ranks, a.role), slices.Index(ranks, b.role))
	if order == 0 {
		x, _ := json.Marshal([]any{a.Key, a.Release, a.span, a.reason})
		y, _ := json.Marshal([]any{b.Key, b.Release, b.span, b.reason})
		order = strings.Compare(string(x), string(y))
	}
	return order < 0
}

// withoutRelays keeps one opinion for each original advisory. Among documents
// that share one, the most cautious role speaks, so that dropping the others
// never hides an effect. Equal roles prefer the original itself, then an entry
// for the exact release, then the more trusted source. Two documents without a
// common advisory stay independent even if a third one cites both.
func withoutRelays(opinions []opinion) []opinion {
	if len(opinions) < 2 {
		return opinions
	}
	type candidate struct {
		*opinion
		own      string
		cited    []string
		original bool
	}
	sorted := make([]candidate, len(opinions))
	// A nil entry means multiple distinct documents cite the same source.
	citedBy := make(map[string]*opinion, len(opinions))
	for i := range opinions {
		o := &opinions[i]
		own, cited := advisories(o.statement)
		sorted[i] = candidate{opinion: o, own: own, cited: cited}
		for _, key := range cited {
			if previous, seen := citedBy[key]; !seen {
				citedBy[key] = o
			} else if previous != o {
				citedBy[key] = nil
			}
		}
	}
	for i := range sorted {
		c := &sorted[i]
		source, cited := citedBy[c.own]
		c.original = c.own != "" && cited && source != c.opinion
	}
	first := func(yes bool) int {
		if yes {
			return 0
		}
		return 1
	}
	slices.SortFunc(sorted, func(a, b candidate) int {
		return cmp.Or(cmp.Compare(slices.Index(ranks, a.role), slices.Index(ranks, b.role)),
			cmp.Compare(first(a.original), first(b.original)),
			cmp.Compare(first(a.Release != ""), first(b.Release != "")),
			strings.Compare(a.Trust, b.Trust), cmp.Compare(a.Document, b.Document))
	})
	// Only retained sources count. A discarded relay citing two independent
	// advisories must not merge them.
	used := make(map[string]bool, len(opinions))
	seen := func(key string) bool { return used[key] }
	kept := make([]opinion, 0, len(opinions))
	for _, o := range sorted {
		if o.own != "" && used[o.own] || slices.ContainsFunc(o.cited, seen) {
			continue
		}
		kept = append(kept, *o.opinion)
		if o.own != "" {
			used[o.own] = true
		}
		for _, key := range o.cited {
			used[key] = true
		}
	}
	slices.SortFunc(kept, func(a, b opinion) int { return cmp.Compare(a.Document, b.Document) })
	return kept
}

// advisories names the document itself and the original advisories it cites.
// GitHub shows one advisory at several addresses and OSV repeats it, all under
// the same GHSA number, which therefore stands for each of them.
func advisories(s statement) (own string, cited []string) {
	name := func(url string) string {
		url = strings.TrimRight(url, "/")
		if id := strings.ToLower(url[strings.LastIndex(url, "/")+1:]); strings.HasPrefix(id, "ghsa-") {
			return id
		}
		return url
	}
	cited = make([]string, 0, len(s.Origins))
	for _, url := range s.Origins {
		cited = append(cited, name(url))
	}
	return name(s.URL), cited
}

// highest returns the top valid base score that applies to the component. A
// document that excludes this component, or that covers only other packages,
// does not lend its score. CVSS 2 counts only without a newer version.
func highest(c component, scores []score, opinions []opinion) *score {
	var best *score
	better := func(a, b *score) bool {
		if old, other := a.CVSS == "2.0", b.CVSS == "2.0"; old != other {
			return other
		}
		if a.Base != b.Base {
			return a.Base > b.Base
		}
		return a.Revision < b.Revision || a.Revision == b.Revision && a.ID < b.ID
	}
	for i := range scores {
		s := &scores[i]
		at, found := slices.BinarySearchFunc(opinions, s.Document, func(o opinion, id int64) int {
			return cmp.Compare(o.Document, id)
		})
		if s.Key != "" && s.Key != c.Package && s.Key != c.Product || found && opinions[at].role == "unaffected" ||
			!found && s.Packages {
			continue
		}
		if best == nil || better(s, best) {
			best = s
		}
	}
	return best
}

// basis identifies the applicability question that a person answers. Revision
// numbers and scores are left out, so that a new score keeps the answer.
func basis(c component, j judgement, opinions []opinion) []byte {
	facts := []any{c.Identity, c.Version, c.Release, j.Verdict, j.Reason, j.Disputed}
	for _, o := range opinions {
		facts = append(facts, []any{o.Document, o.role, o.Key, o.span, o.reason})
	}
	return hash(facts)
}

func digest(j judgement) []byte {
	return hash([]any{ruleVersion, j.Verdict, j.Reason, j.Disputed, j.Urgency, j.Score, j.KEV, j.Evidence})
}

func hash(v any) []byte {
	data, _ := json.Marshal(v)
	sum := sha256.Sum256(data)
	return sum[:]
}
