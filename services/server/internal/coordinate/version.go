package coordinate

import (
	"errors"
	"strings"

	"github.com/google/osv-scalibr/semantic"
)

const (
	Affected   = "affected"
	Unaffected = "unaffected"
	Unknown    = "unknown"
)

// ErrIncomparable means the version cannot be ordered under the package's own rule.
var ErrIncomparable = errors.New("version is not comparable")

// Span states whether versions in it are affected. Exact stands alone. Other
// bounds combine, and an absent bound is open.
type Span struct {
	Exact   string `json:"exact,omitempty"`
	From    string `json:"from,omitempty"`
	After   string `json:"after,omitempty"`
	Before  string `json:"before,omitempty"`
	Through string `json:"through,omitempty"`
	Status  string `json:"status"`
}

// Compare orders two versions of the package with the given key. Ecosystem
// libraries accept arbitrary text, so ranges and placeholders are refused first.
func Compare(key, a, b string) (int, error) {
	if !concreteVersion.MatchString(a) || !concreteVersion.MatchString(b) {
		return 0, ErrIncomparable
	}
	ecosystem := scheme(key)
	if ecosystem == "" {
		// Product versions have no common rule beyond dotted numbers.
		if !dotted.MatchString(a) || !dotted.MatchString(b) {
			if a == b {
				return 0, nil
			}
			return 0, ErrIncomparable
		}
		ecosystem = "npm"
	}
	v, err := semantic.Parse(a, ecosystem)
	if err != nil {
		return 0, ErrIncomparable
	}
	order, err := v.CompareStr(b)
	if err != nil {
		return 0, ErrIncomparable
	}
	return order, nil
}

func (s Span) contains(key, version string) (bool, error) {
	if s.Exact != "" {
		if s.Exact == version {
			return true, nil
		}
		order, err := Compare(key, version, s.Exact)
		return order == 0 && err == nil, err
	}
	for _, bound := range []struct {
		value string
		ok    func(int) bool
	}{
		{s.From, func(o int) bool { return o >= 0 }}, {s.After, func(o int) bool { return o > 0 }},
		{s.Before, func(o int) bool { return o < 0 }}, {s.Through, func(o int) bool { return o <= 0 }},
	} {
		if bound.value == "" || bound.value == "0" && bound.value == s.From {
			continue
		}
		order, err := Compare(key, version, bound.value)
		if err != nil || !bound.ok(order) {
			return false, err
		}
	}
	return true, nil
}

// Check applies spans to a version and returns the deciding span, if any. An
// exact version outranks a range, unless its own status is unknown. Among the
// rest an effect counts first, then a doubt. Otherwise says what an unlisted version is.
// An incomparable span only matters when no other span proves an effect.
func Check(key, version string, spans []Span, otherwise string) (string, *Span, error) {
	if !concreteVersion.MatchString(version) {
		return Unknown, nil, ErrIncomparable
	}
	var hit, fixed *Span
	var failed error
	for i := range spans {
		s := &spans[i]
		inside, err := s.contains(key, version)
		if err != nil {
			failed = err
			continue
		}
		if inside {
			if s.Exact != "" && s.Status != Unknown {
				return s.Status, s, nil
			}
			if hit == nil || s.Status == Affected || s.Status == Unknown && hit.Status == Unaffected {
				hit = s
			}
		} else if s.Status == Affected && s.Before != "" {
			if order, err := Compare(key, version, s.Before); err == nil && order >= 0 {
				fixed = s
			}
		}
	}
	if hit != nil && hit.Status == Affected {
		return Affected, hit, nil
	}
	if failed != nil {
		return Unknown, nil, failed
	}
	if hit != nil {
		return hit.Status, hit, nil
	}
	return otherwise, fixed, nil
}

// Digits reports whether a version string can take part in comparisons.
func Digits(version string) bool { return concreteVersion.MatchString(strings.TrimSpace(version)) }
