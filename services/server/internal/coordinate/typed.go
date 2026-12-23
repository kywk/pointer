package coordinate

import (
	"regexp"
	"slices"
	"strings"
)

var bare = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$`)

// Spellings lists how a product or vendor name appears within package keys,
// which use hyphens or underscores where people type spaces.
func Spellings(name string) []string {
	lower := strings.ToLower(name)
	all := []string{lower}
	for _, join := range []string{"-", "_"} {
		if other := strings.ReplaceAll(lower, " ", join); other != lower {
			all = append(all, other)
		}
	}
	return all
}

// typed lists the ecosystems that a reader may write before a name.
var typed = []string{"maven", "npm", "pypi", "golang", "cargo", "nuget", "gem", "composer", "hex", "pub", "deb", "apk", "rpm"}

// Typed turns the usual spellings of a package into its key. A name without
// its ecosystem stays as it is and matches that name everywhere.
func Typed(s string) (string, bool) {
	kind, _, found := strings.Cut(s, "/")
	group, artifact, coordinates := strings.Cut(s, ":")
	switch {
	case strings.HasPrefix(s, "pkg:"):
		s = strings.TrimPrefix(s, "pkg:")
	case strings.HasPrefix(s, "cpe/"):
		return strings.ToLower(s), strings.Count(s, "/") == 2
	case found && slices.Contains(typed, kind):
		s = strings.ReplaceAll(s, "@", "%40")
	case coordinates && !found:
		s = "maven/" + group + "/" + artifact
	case strings.HasPrefix(s, "@"):
		s = "npm/" + strings.ReplaceAll(s, "@", "%40")
	case found && strings.Contains(kind, "."):
		s = "golang/" + s
	case found:
		return s, false
	default:
		return s, bare.MatchString(s)
	}
	p, err := FromPURL("pkg:" + s)
	return p.Key, err == nil && p.Name != ""
}
