// Package deployment records where builds run and what the evidence proves.
package deployment

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"pointer/server/internal/artifact"
)

// report is one piece of deployment evidence.
type report struct {
	ID       int64
	Source   string
	Action   string // Empty for a snapshot.
	Complete bool
	Observed time.Time
	Members  []member
}

type member struct {
	Build          string     `json:"buildId"`
	Image          string     `json:"imageDigest"`
	Instances      *int       `json:"count"`
	ArtifactType   string     `json:"artifactType,omitempty"`
	ArtifactDigest string     `json:"artifactDigest,omitempty"`
	DeployedAt     *time.Time `json:"deployedAt,omitempty"`
}

const (
	running         = "running"
	removalReported = "removal_reported"

	partial     = "partial"
	confirmed   = "confirmed"
	unconfirmed = "unconfirmed"
)

type version struct {
	member
	Status   string
	Observed time.Time
	Report   int64
}

// conflict names builds about which the evidence contradicts itself.
type conflict struct {
	Code   string   `json:"code"`
	Builds []string `json:"builds"`
}

type view struct {
	State      string
	CompleteAt *time.Time
	Versions   []version
	Conflicts  []conflict
}

// derive combines all evidence about one environment. The order of arrival does
// not matter, so a late report cannot replace newer evidence.
//
// The newest complete listing is the base. Later evidence only adds versions or
// marks a removal, because a single change proves nothing about the others.
func derive(reports []report) view {
	reports = slices.Clone(reports)
	slices.SortFunc(reports, func(a, b report) int {
		return cmp.Or(a.Observed.Compare(b.Observed), cmp.Compare(a.ID, b.ID))
	})
	d := derivation{versions: map[string]version{}, disputed: map[string]map[string]bool{}}
	var out view
	var base time.Time
	for _, r := range reports {
		if r.Complete {
			base = r.Observed
			out.CompleteAt = &base
		}
	}
	if out.CompleteAt != nil {
		d.start(reports, base)
	}
	type observation struct {
		at   time.Time
		gone bool
	}
	last := map[string]observation{}
	for _, r := range reports {
		if r.Complete || out.CompleteAt != nil && r.Observed.Before(base) {
			continue
		}
		for _, m := range r.Members {
			gone := r.removes(m)
			current := observation{r.Observed, gone}
			if old, seen := last[m.Build]; seen && old.at.Equal(r.Observed) && old.gone != gone {
				d.dispute("same_time", m.Build)
				gone = false
			}
			last[m.Build] = current
			known, listed := d.versions[m.Build]
			switch {
			case gone && listed:
				known.Status, known.Observed, known.Report = removalReported, r.Observed, r.ID
				d.versions[m.Build] = known
			case gone && out.CompleteAt == nil:
				d.add(r, m, removalReported)
			case !gone:
				if !listed && out.CompleteAt != nil && r.Observed.Equal(base) {
					d.dispute("same_time", m.Build)
				}
				d.add(r, m, running)
			}
		}
	}
	if len(d.versions) > 0 {
		out.Versions = make([]version, 0, len(d.versions))
		for _, v := range d.versions {
			out.Versions = append(out.Versions, v)
		}
		slices.SortFunc(out.Versions, func(a, b version) int { return cmp.Compare(a.Build, b.Build) })
	}
	out.settle(d.disputed)
	return out
}

func (v *view) settle(disputed map[string]map[string]bool) {
	v.State, v.Conflicts = partial, nil
	for _, code := range slices.Sorted(maps.Keys(disputed)) {
		v.Conflicts = append(v.Conflicts, conflict{code, slices.Sorted(maps.Keys(disputed[code]))})
	}
	switch {
	case len(v.Conflicts) > 0:
		v.State = unconfirmed
	case v.CompleteAt != nil:
		v.State = confirmed
	}
}

// keep adds the earlier conflicts about builds that were not derived again.
func (v *view) keep(before []conflict, derived []string) {
	d := derivation{disputed: map[string]map[string]bool{}}
	for _, x := range v.Conflicts {
		for _, build := range x.Builds {
			d.dispute(x.Code, build)
		}
	}
	for _, x := range before {
		for _, build := range x.Builds {
			if !slices.Contains(derived, build) {
				d.dispute(x.Code, build)
			}
		}
	}
	v.settle(d.disputed)
}

func (r report) removes(m member) bool {
	return r.Action == "remove" || r.Action == "" && m.Instances != nil && *m.Instances == 0
}

type derivation struct {
	versions map[string]version
	disputed map[string]map[string]bool
}

func (d *derivation) dispute(code, build string) {
	if d.disputed[code] == nil {
		d.disputed[code] = map[string]bool{}
	}
	d.disputed[code][build] = true
}

// add records that a build runs. Two artifacts under one build name cannot both
// be right. A count stays known until a listing states a new one.
func (d *derivation) add(r report, m member, status string) {
	old, listed := d.versions[m.Build]
	if listed {
		oldKind, oldDigest, _ := artifact.Normalize(old.Image, old.ArtifactType, old.ArtifactDigest)
		kind, digest, _ := artifact.Normalize(m.Image, m.ArtifactType, m.ArtifactDigest)
		if oldDigest != "" && digest != "" && (oldKind != kind || oldDigest != digest) {
			d.dispute("image_mismatch", m.Build)
		}
		if old.Observed.Equal(r.Observed) && old.DeployedAt != nil && m.DeployedAt != nil && !old.DeployedAt.Equal(*m.DeployedAt) {
			d.dispute("same_time", m.Build)
		}
		if digest == "" {
			m.Image, m.ArtifactType, m.ArtifactDigest = old.Image, old.ArtifactType, old.ArtifactDigest
		}
		if m.Instances == nil {
			m.Instances = old.Instances
		}
	}
	d.versions[m.Build] = version{m, status, r.Observed, r.ID}
}

// start takes over the newest complete listing. Listings of the same moment
// must agree. A manual listing must also agree with what CD last reported,
// since only CD observes the platform itself.
func (d *derivation) start(reports []report, base time.Time) {
	var listings []report
	manual := true
	for _, r := range reports {
		if r.Complete && r.Observed.Equal(base) {
			listings = append(listings, r)
			manual = manual && r.Source == "manual"
		}
	}
	// Each listing contains a build at most once. A running build must
	// appear with the same positive count in every simultaneous listing.
	appearances := map[string]int{}
	for _, r := range listings {
		for _, m := range r.Members {
			if r.removes(m) {
				continue
			}
			if len(listings) > 1 {
				if prior, ok := d.versions[m.Build]; ok && *prior.Instances != *m.Instances {
					d.dispute("same_time", m.Build)
				}
				appearances[m.Build]++
			}
			d.add(r, m, running)
		}
	}
	for build, n := range appearances {
		if n != len(listings) {
			d.dispute("same_time", build)
		}
	}
	for build := range d.disputed["same_time"] {
		v := d.versions[build]
		v.Instances = nil
		d.versions[build] = v
	}
	if !manual {
		return
	}
	for build, claim := range claims(reports, base) {
		if _, listed := d.versions[build]; !listed {
			d.dispute("manual_cd", build)
			d.versions[build] = claim
		}
	}
}

// claims returns the builds that run according to CD at the given time, unless
// CD itself reported a later change of that build.
func claims(reports []report, until time.Time) map[string]version {
	d := derivation{versions: map[string]version{}, disputed: map[string]map[string]bool{}}
	listed := false
	var latest time.Time
	for _, r := range reports {
		if r.Source != "cd" {
			continue
		}
		if r.Observed.After(until) {
			for _, m := range r.Members {
				delete(d.versions, m.Build)
			}
			continue
		}
		// Without a complete listing, only the last change says what runs now.
		// Earlier deployments may have ended without any report.
		if r.Complete || !listed && r.Observed.After(latest) {
			clear(d.versions)
		}
		listed, latest = listed || r.Complete, r.Observed
		for _, m := range r.Members {
			if r.removes(m) {
				delete(d.versions, m.Build)
			} else {
				d.add(r, m, running)
			}
		}
	}
	return d.versions
}
