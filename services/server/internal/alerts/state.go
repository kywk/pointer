// Package alerts follows confirmed risks until they are proven gone. Evidence
// and people change an alert independently: the evidence decides what is
// affected, and only people can verify and close a fix.
package alerts

import (
	"cmp"
	"maps"
	"slices"
	"time"
)

const (
	open         = "open"
	acknowledged = "acknowledged"
	working      = "working"
	fixed        = "fixed"
	accepted     = "accepted"
	review       = "review"
	closed       = "closed"
	excluded     = "excluded"
	promoted     = "promoted"

	affected = "affected"
	disputed = "disputed"
	cleared  = "cleared"
	exited   = "exited"
)

const critical = 9

// Urgency decides how soon people hear of a confirmed hit.
func Urgency(score *float64, kev bool) string {
	switch {
	case kev || score != nil && *score >= critical:
		return "immediate"
	case score != nil && *score >= 7:
		return "daily"
	}
	return "watch"
}

var rank = map[string]int{"watch": 1, "daily": 2, "immediate": 3}

// hit sums up the present judgements of one vulnerability in one build.
type hit struct {
	Confirmed, Suspected, Undetermined bool
	Downgraded, CodeExcluded           bool
	Score                              *float64
	KEV                                bool
	Assessment                         *int64
	Categories                         []string
}

type key struct{ build, vulnerability int64 }

type build struct {
	ID, Service int64
	Name        string
	// Exempt needs the historical label and proof that the build stopped.
	Exempt, Retired bool
	// Without a finished comparison, a missing hit says nothing.
	Matched bool
	// Component classes that the inventory does not list. Libraries that it
	// lists without their dependencies were still compared.
	Missing []string
}

// deployed is a version that may run in an environment.
type deployed struct {
	Name                                    string
	Build                                   *int64
	Gap                                     string
	Count                                   *int
	Report                                  int64
	DeployedAt                              *time.Time
	Modern, Artifact, Coordinates, Snapshot bool
}

type place struct {
	ID, Service int64
	Production  bool
	State       string
	CompleteAt  *time.Time
	Versions    []deployed
}

func (p *place) runs(build int64) bool {
	return p != nil && slices.ContainsFunc(p.Versions, func(d deployed) bool { return d.Build != nil && *d.Build == build })
}

// event is one line of the alert's history.
type event struct {
	Action, From, To string
	Detail           map[string]any
}

type alert struct {
	ID, Service, Vulnerability int64
	Environment, Build         *int64
	State, Standing, Urgency   string
	Score                      *float64
	KEV                        bool
	Categories                 []string
	// Scope lists the builds that an effective risk acceptance covers.
	Scope       []int64
	Versions    map[int64]string
	Predecessor *int64

	// The judgement that confirms each version now.
	storedAssessments map[int64]*int64
	assessments       map[int64]*int64
	refreshed         map[int64]*int64
	successor         *alert
	notice            string
	proofData         *remediation
	activeRecord      int64
	hasHistory        bool
	record            bool
	invalidate        string
	newPeriod         bool
	events            []event
}

func (a *alert) active() bool { return a.State != closed && a.State != excluded && a.State != promoted }

func (a *alert) log(action, to string, detail map[string]any) {
	e := event{Action: action, Detail: detail}
	if to != "" && to != a.State {
		e.From, e.To = a.State, to
		a.State = to
	}
	a.events = append(a.events, e)
}

type facts struct {
	automatic bool
	hits      map[key]hit
	builds    map[int64]build
	places    map[int64]*place
	alerts    []*alert // Oldest first.
}

// evaluate applies the present evidence to all alerts and returns those that
// changed or are new, plus active alerts whose alert_version.assessment_id
// moved to a replacement assessment without triggering alert events.
func (f *facts) evaluate() ([]*alert, []*alert) {
	for _, a := range f.alerts {
		if a.active() {
			f.revise(a)
			f.remediate(a)
		}
	}
	keys := slices.SortedFunc(maps.Keys(f.hits), func(a, b key) int {
		return cmp.Or(cmp.Compare(a.vulnerability, b.vulnerability), cmp.Compare(a.build, b.build))
	})
	places := slices.Sorted(maps.Keys(f.places))
	for _, k := range keys {
		for _, id := range places {
			if p := f.places[id]; p.Production && p.runs(k.build) {
				f.begin(k, p)
			}
		}
	}
	for _, k := range keys {
		f.begin(k, nil)
	}
	f.promote()
	var changed, refreshed []*alert
	for _, a := range f.alerts {
		if len(a.events) == 0 {
			if a.active() {
				for id := range a.Versions {
					want := f.hits[key{id, a.Vulnerability}].Assessment
					if want != nil && (a.storedAssessments[id] == nil || *want != *a.storedAssessments[id]) {
						if a.refreshed == nil {
							a.refreshed = map[int64]*int64{}
						}
						a.refreshed[id] = want
					}
				}
				if len(a.refreshed) > 0 {
					refreshed = append(refreshed, a)
				}
			}
			continue
		}
		a.assessments = map[int64]*int64{}
		for id := range a.Versions {
			a.assessments[id] = f.hits[key{id, a.Vulnerability}].Assessment
		}
		changed = append(changed, a)
	}
	return changed, refreshed
}

// present reports whether nothing proves that the build stopped running.
func (f *facts) present(a *alert, id int64) bool {
	if a.Environment != nil {
		return f.places[*a.Environment].runs(id)
	}
	if !f.builds[id].Retired {
		return true
	}
	for _, p := range f.places {
		if p.runs(id) {
			return true
		}
	}
	return false
}

func overlap(a, b []string) bool {
	return slices.ContainsFunc(a, func(s string) bool { return slices.Contains(b, s) })
}

// revise updates what an open alert covers and how serious it is.
func (f *facts) revise(a *alert) {
	// Reports after demotion cannot establish an exit from production.
	if a.Environment != nil && !f.places[*a.Environment].Production {
		return
	}
	previous := a.Standing
	moved := map[string][]string{}
	var returned []int64
	for _, id := range slices.Sorted(maps.Keys(a.Versions)) {
		h, judged := f.hits[key{id, a.Vulnerability}]
		b := f.builds[id]
		next := a.Versions[id]
		switch {
		case !f.present(a, id):
			next = exited
		case h.Confirmed || h.Suspected:
			next = affected
		case b.Matched && !h.Undetermined && (judged || h.CodeExcluded || !overlap(b.Missing, a.Categories)):
			next = excluded
		}
		if next != a.Versions[id] {
			moved[next] = append(moved[next], b.Name)
			a.Versions[id] = next
			if next == affected {
				returned = append(returned, id)
			}
		}
	}
	if a.Environment != nil {
		for _, d := range f.places[*a.Environment].Versions {
			if d.Build == nil {
				continue
			}
			if _, known := a.Versions[*d.Build]; !known && f.hits[key{*d.Build, a.Vulnerability}].Confirmed {
				a.Versions[*d.Build] = affected
				moved[affected] = append(moved[affected], d.Name)
				returned = append(returned, *d.Build)
			}
		}
	}
	score, kev, standing, judged, downgraded := f.level(a)
	if len(moved) > 0 || standing != a.Standing {
		detail := map[string]any{"standing": standing}
		for state, names := range moved {
			detail[state] = names
		}
		a.Standing = standing
		a.log("evidence", "", detail)
	}
	if len(returned) > 0 {
		a.newPeriod = previous == cleared && a.Environment != nil
		switch {
		case a.State == fixed:
			a.log("affected_again", working, nil)
		case a.State == accepted && slices.ContainsFunc(returned, func(id int64) bool { return !slices.Contains(a.Scope, id) }):
			a.log("scope_changed", review, nil)
			a.notice = "scope_changed"
		}
	}
	if judged {
		f.rescore(a, score, kev, downgraded)
	}
}

// level takes the highest score among the affected versions. A disputed hit
// counts only while nothing is confirmed, so an existing alert stays.
func (f *facts) level(a *alert) (score *float64, kev bool, standing string, judged bool, downgraded bool) {
	standing = cleared
	var confirmed, suspected []hit
	for id, state := range a.Versions {
		if state != affected {
			continue
		}
		if standing == cleared {
			standing = a.Standing
			if standing == cleared {
				standing = affected
			}
		}
		h := f.hits[key{id, a.Vulnerability}]
		if h.Confirmed {
			confirmed = append(confirmed, h)
		} else if h.Suspected {
			suspected = append(suspected, h)
		}
	}
	used := confirmed
	if len(confirmed) > 0 {
		standing = affected
		downgraded = true
		for _, h := range confirmed {
			downgraded = downgraded && h.Downgraded
		}
	} else if len(suspected) > 0 {
		used, standing = suspected, disputed
	}
	for _, h := range used {
		kev = kev || h.KEV
		if h.Score != nil && (score == nil || *h.Score > *score) {
			score = h.Score
		}
		for _, c := range h.Categories {
			if !slices.Contains(a.Categories, c) {
				a.Categories = append(a.Categories, c)
			}
		}
	}
	return score, kev, standing, len(used) > 0, downgraded
}

// rescore announces a rise to another level, a new KEV entry and a score that
// becomes critical. Smaller changes only update the alert.
func (f *facts) rescore(a *alert, score *float64, kev, downgraded bool) {
	high := func(s *float64) bool { return s != nil && *s >= critical }
	urgency := Urgency(score, kev)
	if downgraded {
		urgency = "watch"
	}
	raised := !downgraded && (rank[urgency] > rank[a.Urgency] || kev && !a.KEV || high(score) && !high(a.Score))
	same := (score == nil) == (a.Score == nil) && (score == nil || *score == *a.Score)
	if same && kev == a.KEV && urgency == a.Urgency {
		return
	}
	detail := map[string]any{"score": score, "kev": kev, "urgency": urgency, "previousScore": a.Score, "previousUrgency": a.Urgency}
	a.Score, a.KEV, a.Urgency = score, kev, urgency
	if !raised {
		action := "rescored"
		if downgraded && detail["previousUrgency"] != "watch" {
			action = "code_usage_downgraded"
		}
		a.log(action, "", detail)
		return
	}
	to := ""
	if a.State == accepted && urgency == "immediate" {
		to = review
	}
	a.log("raised", to, detail)
	a.notice = "raised"
}

// begin opens an alert for a confirmed hit that no alert follows yet. Without
// a place it is a warning about a build that is not in production.
func (f *facts) begin(k key, p *place) {
	h, b := f.hits[k], f.builds[k.build]
	if !h.Confirmed || b.Exempt || p == nil && f.covered(k) {
		return
	}
	a := &alert{Service: b.Service, Vulnerability: k.vulnerability, State: open, Standing: affected, Versions: map[int64]string{k.build: affected}}
	if p != nil {
		a.Environment = &p.ID
		for _, d := range p.Versions {
			if d.Build != nil && f.hits[key{*d.Build, k.vulnerability}].Confirmed {
				a.Versions[*d.Build] = affected
			}
		}
	} else {
		a.Build = &k.build
	}
	var downgraded bool
	a.Score, a.KEV, _, _, downgraded = f.level(a)
	a.Urgency = Urgency(a.Score, a.KEV)
	if downgraded {
		a.Urgency = "watch"
	}
	if a.Urgency == "watch" {
		return
	}
	for _, old := range f.alerts {
		if old.Vulnerability != a.Vulnerability || !equal(old.Environment, a.Environment) || !equal(old.Build, a.Build) {
			continue
		}
		if old.active() {
			return
		}
		a.Predecessor = &old.ID
	}
	a.log("opened", "", map[string]any{"score": a.Score, "kev": a.KEV, "urgency": a.Urgency})
	a.notice = "opened"
	f.alerts = append(f.alerts, a)
}

func equal(a, b *int64) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

// covered reports whether a build in production, or one that people already
// dealt with, needs no further warning.
func (f *facts) covered(k key) bool {
	for _, p := range f.places {
		if p.Production && p.runs(k.build) {
			return true
		}
	}
	return slices.ContainsFunc(f.alerts, func(a *alert) bool {
		state, listed := a.Versions[k.build]
		if a.Vulnerability != k.vulnerability || !listed {
			return false
		}
		if a.Build != nil {
			return a.State != excluded
		}
		return state != excluded
	})
}

// promote ends build warnings whose build reached production. The production
// alert starts anew, so that people take over and are reminded again.
func (f *facts) promote() {
	for _, a := range f.alerts {
		if a.Build == nil || !a.active() {
			continue
		}
		at := slices.IndexFunc(f.alerts, func(o *alert) bool {
			return o.Environment != nil && o.active() && o.Vulnerability == a.Vulnerability && o.Versions[*a.Build] == affected
		})
		if at >= 0 {
			a.successor = f.alerts[at]
			a.log("promoted", promoted, nil)
			a.notice = ""
		}
	}
}

// Blocker names what still keeps an alert from being closed as fixed.
type Blocker struct {
	Code   string   `json:"code"`
	Builds []string `json:"builds"`
}

type blocker = Blocker

// blockers checks the proof for closing. In production a complete listing must
// show that every affected version left, and every version that runs instead
// needs an inventory that excludes the vulnerability.
func (f *facts) blockers(a *alert) []Blocker {
	found := map[string][]string{}
	for id, state := range a.Versions {
		if state == affected {
			found["still_affected"] = append(found["still_affected"], f.builds[id].Name)
		}
	}
	out := []Blocker{}
	if a.Environment != nil {
		p := f.places[*a.Environment]
		if !p.Production {
			return []Blocker{{"environment_demoted", []string{}}}
		}
		switch p.State {
		case "partial":
			out = append(out, Blocker{"no_snapshot", []string{}})
		case "unconfirmed":
			out = append(out, Blocker{"deployment_conflict", []string{}})
		}
		for _, d := range p.Versions {
			if d.Gap != "" {
				found[d.Gap] = append(found[d.Gap], d.Name)
				continue
			}
			b := f.builds[*d.Build]
			h, judged := f.hits[key{b.ID, a.Vulnerability}]
			switch {
			case a.Versions[b.ID] == affected:
			case h.Confirmed || h.Suspected:
				found["suspected"] = append(found["suspected"], b.Name)
			case h.Undetermined:
				found["unlisted_version"] = append(found["unlisted_version"], b.Name)
			case !b.Matched:
				found["not_compared"] = append(found["not_compared"], b.Name)
			case !judged && overlap(b.Missing, a.Categories):
				found["not_listed"] = append(found["not_listed"], b.Name)
			}
		}
	}
	for _, code := range slices.Sorted(maps.Keys(found)) {
		slices.Sort(found[code])
		out = append(out, Blocker{code, found[code]})
	}
	if len(out) == 0 && a.Environment != nil && f.strict(a) {
		return f.remediationBlockers(a)
	}
	return out
}

// proof tells whether the versions left, or whether the evidence excludes all
// of them. The two reasons for closing are kept apart.
func (a *alert) proof() (left, ruledOut bool) {
	ruledOut = true
	for _, state := range a.Versions {
		left = left || state == exited
		ruledOut = ruledOut && state == excluded
	}
	return left, ruledOut
}
