package intelligence

import (
	"bytes"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"time"

	gocvss20 "github.com/pandatix/go-cvss/20"
	gocvss30 "github.com/pandatix/go-cvss/30"
	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"
	"pointer/server/internal/coordinate"
)

// record is one document in the common form shared by every source format.
type record struct {
	ID, Kind, URL, Title, Body string
	Published, Modified        time.Time
	Withdrawn                  bool
	// Names identify the same vulnerability. Upstream names what a distribution
	// record is based on. Mentions only relate an article to vulnerabilities.
	Names, Upstream, Mentions []string
	// Origins are the vendor advisories cited as the basis of this document.
	Origins  []string
	Affected []affected
	Scores   []score
	Raw      []byte
}

type affected struct {
	Key         string            `json:"key"`
	Name        string            `json:"name"`
	Release     string            `json:"release"`
	Otherwise   string            `json:"otherwise"`
	Conditional bool              `json:"conditional"`
	Spans       []coordinate.Span `json:"spans"`
}

type score struct {
	Key    string  `json:"key"`
	Origin string  `json:"origin"`
	CVSS   string  `json:"cvss"`
	Vector string  `json:"vector"`
	Base   float64 `json:"base"`
}

// scoreOf recalculates the base score, so a feed cannot state a number that
// its own vector does not support.
func scoreOf(vector, origin, key string) (score, bool) {
	s := score{Key: key, Origin: oneLine(origin, 200), Vector: vector}
	switch {
	case strings.HasPrefix(vector, "CVSS:4.0/"):
		v, err := gocvss40.ParseVector(vector)
		if err != nil {
			return s, false
		}
		s.CVSS, s.Base = "4.0", v.Score()
	case strings.HasPrefix(vector, "CVSS:3.1/"):
		v, err := gocvss31.ParseVector(vector)
		if err != nil {
			return s, false
		}
		s.CVSS, s.Base = "3.1", v.BaseScore()
	case strings.HasPrefix(vector, "CVSS:3.0/"):
		v, err := gocvss30.ParseVector(vector)
		if err != nil {
			return s, false
		}
		s.CVSS, s.Base = "3.0", v.BaseScore()
	default:
		v, err := gocvss20.ParseVector(strings.Trim(vector, "()"))
		if err != nil {
			return s, false
		}
		s.CVSS, s.Base = "2.0", v.BaseScore()
	}
	return s, true
}

func (r *record) addScore(vector, origin, key string) {
	if s, ok := scoreOf(vector, origin, key); ok && !slices.Contains(r.Scores, s) {
		r.Scores = append(r.Scores, s)
	}
}

// Vulnerability databases repeat others, so a link to them is no original advisory.
var databases = []string{"nvd.nist.gov", "www.cve.org", "cve.org", "cve.mitre.org", "osv.dev"}

func (r *record) addOrigin(raw string) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || slices.Contains(databases, strings.ToLower(u.Host)) {
		return
	}
	u.Scheme, u.Host, u.Fragment = "https", strings.ToLower(u.Host), ""
	u.Path = strings.TrimSuffix(u.Path, "/")
	if link := u.String(); !slices.Contains(r.Origins, link) && len(r.Origins) < 50 {
		r.Origins = append(r.Origins, link)
	}
}

func webLink(raw string) string {
	raw = strings.TrimSpace(raw)
	if u, err := url.Parse(raw); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && len(raw) < 2000 {
		return raw
	}
	return ""
}

func instant(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05.999", "2006-01-02", time.RFC1123Z, time.RFC1123,
		"Mon, 2 Jan 2006 15:04:05 -0700", "Mon, 2 Jan 2006 15:04:05 MST"} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func parseOSV(raw []byte) (record, error) {
	var d struct {
		ID, Summary, Details, Published, Modified, Withdrawn string
		Aliases, Upstream                                    []string
		References                                           []struct{ Type, URL string }
		Severity                                             []struct{ Type, Score string }
		Affected                                             []struct {
			Package  struct{ Ecosystem, Name string }
			Versions []string
			Severity []struct{ Type, Score string }
			Ranges   []struct {
				Type   string
				Events []struct {
					Introduced, Fixed string
					LastAffected      string `json:"last_affected"`
				}
			}
		}
	}
	if json.Unmarshal(raw, &d) != nil || d.ID == "" || len(d.ID) > 200 || instant(d.Modified).IsZero() {
		return record{}, errFormat
	}
	r := record{ID: d.ID, Kind: "vulnerability", URL: "https://osv.dev/vulnerability/" + url.PathEscape(d.ID),
		Title: oneLine(d.Summary, 300), Body: tidy(d.Details), Published: instant(d.Published), Modified: instant(d.Modified),
		Withdrawn: d.Withdrawn != "", Names: append([]string{d.ID}, d.Aliases...), Upstream: d.Upstream, Raw: raw}
	if r.Title == "" {
		r.Title = oneLine(d.ID+" "+r.Body, 160)
	}
	for _, ref := range d.References {
		if ref.Type == "ADVISORY" {
			r.addOrigin(ref.URL)
		}
	}
	for _, s := range d.Severity {
		r.addScore(s.Score, d.ID, "")
	}
	for _, a := range d.Affected {
		p, ok := coordinate.FromOSV(a.Package.Ecosystem, a.Package.Name)
		if !ok {
			continue
		}
		item := affected{Key: p.Key, Name: p.Name, Release: p.Release, Otherwise: coordinate.Unaffected}
		for _, rng := range a.Ranges {
			if rng.Type != "ECOSYSTEM" && rng.Type != "SEMVER" {
				continue
			}
			open := -1
			for _, e := range rng.Events {
				switch {
				case e.Introduced != "":
					item.Spans = append(item.Spans, coordinate.Span{From: e.Introduced, Status: coordinate.Affected})
					open = len(item.Spans) - 1
				case open >= 0 && e.Fixed != "":
					item.Spans[open].Before = e.Fixed
					open = -1
				case open >= 0 && e.LastAffected != "":
					item.Spans[open].Through = e.LastAffected
					open = -1
				}
			}
		}
		// The version list enumerates the ranges. It only adds facts without them.
		if len(item.Spans) == 0 {
			for _, v := range a.Versions {
				item.Spans = append(item.Spans, coordinate.Span{Exact: v, Status: coordinate.Affected})
			}
		}
		if len(item.Spans) == 0 {
			item.Otherwise = coordinate.Unknown
		}
		r.Affected = append(r.Affected, item)
		for _, s := range a.Severity {
			r.addScore(s.Score, d.ID, p.Key)
		}
	}
	return r, nil
}

// Package registries that a CVE record may name instead of a purl.
var registries = map[string]string{
	"repo.maven.apache.org": "Maven", "repo1.maven.org": "Maven", "registry.npmjs.org": "npm", "www.npmjs.com": "npm",
	"pypi.org": "PyPI", "pypi.python.org": "PyPI", "pkg.go.dev": "Go", "proxy.golang.org": "Go", "crates.io": "crates.io",
	"www.nuget.org": "NuGet", "nuget.org": "NuGet", "rubygems.org": "RubyGems", "packagist.org": "Packagist",
}

func parseCVE(raw []byte) (record, error) {
	type metric map[string]json.RawMessage
	type container struct {
		ProviderMetadata struct{ OrgID, ShortName string }
		Title            string
		Descriptions     []struct{ Lang, Value string }
		References       []struct {
			URL  string
			Tags []string
		}
		Metrics  []metric
		Affected []struct {
			PackageName, CollectionURL, PackageURL, DefaultStatus string
			CPEs                                                  []string
			Versions                                              []struct {
				Version, Status, LessThan, LessThanOrEqual, VersionType string
				Changes                                                 []struct{ At, Status string }
			}
		}
	}
	var d struct {
		CVEMetadata struct{ CVEID, State, DatePublished, DateUpdated string }
		Containers  struct {
			CNA container
			ADP []container
		}
	}
	if json.Unmarshal(raw, &d) != nil || !isCVE(d.CVEMetadata.CVEID) {
		return record{}, errFormat
	}
	m, cna := d.CVEMetadata, d.Containers.CNA
	r := record{ID: m.CVEID, Kind: "vulnerability", URL: "https://www.cve.org/CVERecord?id=" + m.CVEID, Title: oneLine(cna.Title, 300),
		Published: instant(m.DatePublished), Modified: instant(m.DateUpdated), Withdrawn: m.State == "REJECTED", Names: []string{m.CVEID}, Raw: raw}
	for _, text := range cna.Descriptions {
		if strings.HasPrefix(text.Lang, "en") || r.Body == "" {
			r.Body = plain(text.Value)
		}
	}
	if r.Title == "" {
		r.Title = oneLine(m.CVEID+" "+r.Body, 160)
	}
	for _, ref := range cna.References {
		if slices.Contains(ref.Tags, "vendor-advisory") {
			r.addOrigin(ref.URL)
		}
	}
	for _, c := range append([]container{cna}, d.Containers.ADP...) {
		for _, each := range c.Metrics {
			for name, value := range each {
				var cvss struct{ VectorString string }
				if strings.HasPrefix(name, "cvss") && json.Unmarshal(value, &cvss) == nil && cvss.VectorString != "" {
					r.addScore(cvss.VectorString, c.ProviderMetadata.ShortName, "")
				}
			}
		}
	}
	for _, a := range cna.Affected {
		var keys []coordinate.Package
		if p, err := coordinate.FromPURL(a.PackageURL); err == nil {
			keys = append(keys, p)
		} else if u, err := url.Parse(a.CollectionURL); err == nil {
			if p, ok := coordinate.FromOSV(registries[strings.ToLower(u.Host)], a.PackageName); ok {
				keys = append(keys, p)
			}
		}
		for _, name := range a.CPEs {
			if p, ok := coordinate.FromCPE(name); ok && !slices.ContainsFunc(keys, func(k coordinate.Package) bool { return k.Key == p.Key }) {
				keys = append(keys, p)
			}
		}
		if len(keys) == 0 {
			continue
		}
		otherwise := coordinate.Unknown
		if a.DefaultStatus == coordinate.Affected || a.DefaultStatus == coordinate.Unaffected {
			otherwise = a.DefaultStatus
		}
		var spans []coordinate.Span
		for _, v := range a.Versions {
			if v.VersionType == "git" || v.Status != coordinate.Affected && v.Status != coordinate.Unaffected {
				continue
			}
			if v.LessThan == "" && v.LessThanOrEqual == "" {
				if v.Version == "*" {
					spans = append(spans, coordinate.Span{From: "0", Status: v.Status})
				} else {
					spans = append(spans, coordinate.Span{Exact: v.Version, Status: v.Status})
				}
				continue
			}
			// Status changes split one range into consecutive spans.
			span := coordinate.Span{From: v.Version, Status: v.Status}
			for _, change := range v.Changes {
				if change.At == "" || change.Status != coordinate.Affected && change.Status != coordinate.Unaffected {
					continue
				}
				span.Before = change.At
				spans = append(spans, span)
				span = coordinate.Span{From: change.At, Status: change.Status}
			}
			if v.LessThan != "*" {
				span.Before = v.LessThan
			}
			if v.LessThanOrEqual != "*" {
				span.Through = v.LessThanOrEqual
			}
			spans = append(spans, span)
		}
		for _, p := range keys {
			r.Affected = append(r.Affected, affected{Key: p.Key, Name: p.Name, Release: p.Release, Otherwise: otherwise, Spans: spans})
		}
	}
	return r, nil
}

func parseNVD(raw []byte) (record, error) {
	var d struct {
		ID, Published, LastModified, VulnStatus string
		Descriptions                            []struct{ Lang, Value string }
		References                              []struct {
			URL  string
			Tags []string
		}
		Metrics        map[string]json.RawMessage
		Configurations []struct {
			Operator string
			Nodes    []struct {
				Negate   bool
				CPEMatch []struct {
					Vulnerable                                 bool
					Criteria                                   string
					VersionStartIncluding, VersionEndIncluding string
					VersionStartExcluding, VersionEndExcluding string
				}
			}
		}
	}
	if json.Unmarshal(raw, &d) != nil || !isCVE(d.ID) {
		return record{}, errFormat
	}
	r := record{ID: d.ID, Kind: "vulnerability", URL: "https://nvd.nist.gov/vuln/detail/" + d.ID, Published: instant(d.Published),
		Modified: instant(d.LastModified), Withdrawn: d.VulnStatus == "Rejected", Names: []string{d.ID}, Raw: raw}
	for _, text := range d.Descriptions {
		if text.Lang == "en" {
			r.Body = plain(text.Value)
		}
	}
	r.Title = oneLine(d.ID+" "+r.Body, 160)
	for _, ref := range d.References {
		if slices.Contains(ref.Tags, "Vendor Advisory") {
			r.addOrigin(ref.URL)
		}
	}
	for name, value := range d.Metrics {
		var metrics []struct {
			Source   string
			CVSSData struct{ VectorString string }
		}
		if strings.HasPrefix(name, "cvssMetric") && json.Unmarshal(value, &metrics) == nil {
			for _, each := range metrics {
				r.addScore(each.CVSSData.VectorString, each.Source, "")
			}
		}
	}
	type product struct {
		key         string
		conditional bool
	}
	products := map[product]int{}
	for _, c := range d.Configurations {
		conditional := c.Operator == "AND"
		for _, node := range c.Nodes {
			for _, match := range node.CPEMatch {
				p, ok := coordinate.FromCPE(match.Criteria)
				if !ok || !match.Vulnerable || node.Negate {
					continue
				}
				i, known := products[product{p.Key, conditional}]
				if !known {
					i = len(r.Affected)
					products[product{p.Key, conditional}] = i
					r.Affected = append(r.Affected, affected{Key: p.Key, Name: p.Name, Otherwise: coordinate.Unaffected, Conditional: conditional})
				}
				span := coordinate.Span{Exact: p.Version, Status: coordinate.Affected}
				if p.Version == "" {
					span = coordinate.Span{From: match.VersionStartIncluding, After: match.VersionStartExcluding,
						Before: match.VersionEndExcluding, Through: match.VersionEndIncluding, Status: coordinate.Affected}
				}
				r.Affected[i].Spans = append(r.Affected[i].Spans, span)
			}
		}
	}
	return r, nil
}

func parseKEV(raw []byte) (record, error) {
	var d struct{ CVEID, VendorProject, Product, VulnerabilityName, DateAdded, ShortDescription, RequiredAction, DueDate string }
	if json.Unmarshal(raw, &d) != nil || !isCVE(d.CVEID) || instant(d.DateAdded).IsZero() {
		return record{}, errFormat
	}
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil {
		return record{}, errFormat
	}
	return record{ID: d.CVEID, Kind: "kev", URL: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + d.CVEID,
		Title: oneLine(d.VulnerabilityName, 300), Body: tidy(d.VendorProject + " " + d.Product + "\n" + d.ShortDescription + "\n" + d.RequiredAction),
		Published: instant(d.DateAdded), Names: []string{d.CVEID}, Raw: compact.Bytes()}, nil
}
