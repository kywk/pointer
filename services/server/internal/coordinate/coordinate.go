// Package coordinate gives advisories and inventories one spelling for the
// same package, so that they can be joined without comparing display names.
package coordinate

import (
	"regexp"
	"strings"

	"github.com/package-url/packageurl-go"
)

// Package is a normalized package position. Key omits the version, for example
// maven/org.example/ledger, deb/debian/openssl or cpe/nodejs/node.js. Release
// is the distribution release whose packages use their own fixed versions.
type Package struct {
	Key, Name, Release, Version string
}

// OSV ecosystem names with the purl type and namespace that inventories use.
var ecosystems = map[string][2]string{
	"Maven": {"maven"}, "npm": {"npm"}, "PyPI": {"pypi"}, "Go": {"golang"}, "crates.io": {"cargo"},
	"NuGet": {"nuget"}, "RubyGems": {"gem"}, "Packagist": {"composer"}, "Hex": {"hex"}, "Pub": {"pub"},
	"Debian": {"deb", "debian"}, "Ubuntu": {"deb", "ubuntu"}, "Alpine": {"apk", "alpine"},
	"Wolfi": {"apk", "wolfi"}, "Chainguard": {"apk", "chainguard"},
	"Rocky Linux": {"rpm", "rocky"}, "AlmaLinux": {"rpm", "almalinux"}, "Red Hat": {"rpm", "redhat"},
}

var codenames = map[string]string{"buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14",
	"bionic": "18.04", "focal": "20.04", "jammy": "22.04", "noble": "24.04"}

// FromOSV reports false for ecosystems without a purl equivalent and for
// Ubuntu Pro, whose fixes are not part of the ordinary release.
func FromOSV(ecosystem, name string) (Package, bool) {
	base, release, _ := strings.Cut(ecosystem, ":")
	kind, ok := ecosystems[base]
	if !ok || name == "" || strings.HasPrefix(release, "Pro") {
		return Package{}, false
	}
	namespace := kind[1]
	if namespace == "" {
		separator := "/"
		if base == "Maven" {
			separator = ":"
		}
		if i := strings.LastIndex(name, separator); i > 0 {
			namespace, name = name[:i], name[i+1:]
		}
	}
	p, err := normalize(packageurl.NewPackageURL(kind[0], namespace, name, "", nil, ""))
	p.Release = releaseOf(kind[1], strings.TrimSuffix(strings.TrimPrefix(release, "v"), ":LTS"))
	return p, err == nil
}

// FromPURL reads an inventory coordinate. Debian, Ubuntu and Alpine advisories
// name source packages, so a stated upstream package replaces the binary name.
func FromPURL(raw string) (Package, error) {
	u, err := packageurl.FromString(raw)
	if err != nil {
		return Package{}, err
	}
	version, qualifiers := u.Version, u.Qualifiers.Map()
	if u.Type == "deb" || u.Type == "apk" {
		if upstream := qualifiers["upstream"]; upstream != "" {
			name, sourceVersion, found := strings.Cut(upstream, "@")
			u.Name = name
			if found {
				version = sourceVersion
			}
		}
	}
	p, err := normalize(&u)
	p.Version = strings.TrimSpace(version)
	if p.Key == "golang/stdlib" {
		p.Version = strings.TrimPrefix(p.Version, "go")
	}
	p.Release = releaseOf(u.Namespace, qualifiers["distro"])
	return p, err
}

func normalize(u *packageurl.PackageURL) (Package, error) {
	if err := u.Normalize(); err != nil {
		return Package{}, err
	}
	name := u.Name
	if u.Namespace != "" {
		name = u.Namespace + "/" + name
	}
	if u.Type == "nuget" {
		name = strings.ToLower(name)
	}
	return Package{Key: u.Type + "/" + name, Name: strings.ToLower(name)}, nil
}

func releaseOf(distribution, value string) string {
	value = strings.ToLower(value)
	if number, ok := codenames[value]; ok {
		return number
	}
	value = strings.TrimPrefix(value, distribution+"-")
	if value == "" || value[0] < '0' || value[0] > '9' {
		return ""
	}
	parts := strings.Split(value, ".")
	keep := 1
	if distribution == "alpine" || distribution == "ubuntu" {
		keep = 2
	}
	return strings.Join(parts[:min(keep, len(parts))], ".")
}

// FromCPE reads vendor, product and version of a CPE 2.3 name. Hardware and
// names without a concrete vendor or product are not usable.
func FromCPE(raw string) (Package, bool) {
	var parts []string
	var part strings.Builder
	for i := 0; i < len(raw); i++ {
		switch {
		case raw[i] == '\\' && i+1 < len(raw):
			i++
			part.WriteByte(raw[i])
		case raw[i] == ':':
			parts = append(parts, part.String())
			part.Reset()
		default:
			part.WriteByte(raw[i])
		}
	}
	parts = append(parts, part.String())
	if len(parts) != 13 || parts[0] != "cpe" || parts[1] != "2.3" || parts[2] == "h" {
		return Package{}, false
	}
	vendor, product, version, update := strings.ToLower(parts[3]), strings.ToLower(parts[4]), parts[5], parts[6]
	if concrete(vendor) == "" || concrete(product) == "" {
		return Package{}, false
	}
	if version = concrete(version); version != "" && concrete(update) != "" {
		version += "-" + update
	}
	return Package{Key: "cpe/" + vendor + "/" + product, Name: product, Version: version}, true
}

func concrete(v string) string {
	if v == "*" || v == "-" {
		return ""
	}
	return v
}

var concreteVersion = regexp.MustCompile(`^[vV]?[0-9][^\s<>|,^*]*$`)
var dotted = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)

// scheme selects the ecosystem ordering rule, empty when none is known.
func scheme(key string) string {
	kind, rest, _ := strings.Cut(key, "/")
	namespace, _, _ := strings.Cut(rest, "/")
	for name, e := range ecosystems {
		if e[0] == kind && (e[1] == "" || e[1] == namespace) {
			return name
		}
	}
	if kind == "rpm" {
		return "Red Hat"
	}
	return ""
}

// Indexed reports whether structured advisories list this ecosystem by
// package, which makes a CPE product match only a lead for such a component.
func Indexed(key string) bool { return scheme(key) != "" }
