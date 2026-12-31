package coordinate

import (
	"errors"
	"testing"
)

func TestAdvisoryAndInventoryShareKeys(t *testing.T) {
	for _, c := range []struct{ ecosystem, name, purl, key, release, version string }{
		{"Maven", "org.example:ledger", "pkg:maven/org.example/ledger@1.4", "maven/org.example/ledger", "", "1.4"},
		{"npm", "@vue/core", "pkg:npm/%40vue/core@3.5.0", "npm/@vue/core", "", "3.5.0"},
		{"npm", "ledger", "pkg:npm/ledger@1.4", "npm/ledger", "", "1.4"},
		{"PyPI", "Ruamel_Yaml", "pkg:pypi/ruamel-yaml@0.1", "pypi/ruamel-yaml", "", "0.1"},
		{"Go", "github.com/Foo/Bar/v2", "pkg:golang/github.com/foo/bar/v2@v2.1.0", "golang/github.com/foo/bar/v2", "", "v2.1.0"},
		{"Go", "stdlib", "pkg:golang/stdlib@go1.21.5", "golang/stdlib", "", "1.21.5"},
		{"NuGet", "Newtonsoft.Json", "pkg:nuget/newtonsoft.json@13.0.1", "nuget/newtonsoft.json", "", "13.0.1"},
		{"Debian:12", "openssl", "pkg:deb/debian/libssl3@3.0.11-1?arch=amd64&upstream=openssl&distro=debian-12.5", "deb/debian/openssl", "12", "3.0.11-1"},
		{"Debian:12", "glibc", "pkg:deb/debian/glibc@2.36-9?distro=bookworm", "deb/debian/glibc", "12", "2.36-9"},
		{"Alpine:v3.19", "openssl", "pkg:apk/alpine/libcrypto3@3.1.4-r1?upstream=openssl&distro=alpine-3.19.1", "apk/alpine/openssl", "3.19", "3.1.4-r1"},
		{"Debian:12", "openssl", "pkg:deb/debian/libssl3@3.0.11-1+b1?epoch=2&upstream=openssl%401:3.0.11-1&distro=debian-12", "deb/debian/openssl", "12", "1:3.0.11-1"},
		{"Debian:12", "shadow", "pkg:deb/debian/shadow@4.13-1?epoch=1&distro=debian-12", "deb/debian/shadow", "12", "1:4.13-1"},
		{"Red Hat", "openssl", "pkg:rpm/redhat/openssl@1:3.0.7-1?epoch=1", "rpm/redhat/openssl", "", "1:3.0.7-1"},
		{"Red Hat:9", "openssl", "pkg:rpm/redhat/openssl@3.0.7-1?distro=rhel-9", "rpm/redhat/openssl", "9", "3.0.7-1"},
		{"Ubuntu:22.04:LTS", "openssl", "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?distro=ubuntu-22.04", "deb/ubuntu/openssl", "22.04", "3.0.2-0ubuntu1"},
	} {
		advisory, ok := FromOSV(c.ecosystem, c.name)
		if !ok || advisory.Key != c.key || advisory.Release != c.release {
			t.Errorf("advisory %s %s: %+v", c.ecosystem, c.name, advisory)
		}
		item, err := FromPURL(c.purl)
		if err != nil || item.Key != c.key || item.Release != c.release || item.Version != c.version || item.Name != advisory.Name {
			t.Errorf("inventory %s: %+v %v", c.purl, item, err)
		}
	}
	for _, c := range [][2]string{{"Ubuntu:Pro:22.04:LTS", "openssl"}, {"GIT", "x"}, {"npm", ""}} {
		if p, ok := FromOSV(c[0], c[1]); ok {
			t.Errorf("unexpected coordinate %+v", p)
		}
	}
	for _, raw := range []string{"pkg:deb/debian/openssl@3.0?distro=sid", "pkg:rpm/rocky/openssl@3.0?distro=rhel-9", "pkg:rpm/redhat/openssl@3.0?distro=rhel-9.x"} {
		if p, _ := FromPURL(raw); p.Release != "" {
			t.Errorf("%s: unknown release guessed as %q", raw, p.Release)
		}
	}
}

func TestEpochDecidesRPMComparison(t *testing.T) {
	fixed := []Span{{From: "0", Before: "1:3.0.7-5.el9", Status: Affected}}
	for _, c := range [][2]string{{"", Affected}, {"?epoch=1", Unaffected}, {"?epoch=0", Affected}} {
		p, err := FromPURL("pkg:rpm/redhat/openssl@3.0.7-9.el9" + c[0])
		if err != nil {
			t.Fatal(err)
		}
		if got, _, err := Check(p.Key, p.Version, fixed, Unaffected); err != nil || got != c[1] {
			t.Errorf("%q: %s %v, want %s", c[0], got, err, c[1])
		}
	}
}

func TestCPE(t *testing.T) {
	p, ok := FromCPE(`cpe:2.3:a:nodejs:node.js:20.1.0:*:*:*:lts:*:*:*`)
	if !ok || p.Key != "cpe/nodejs/node.js" || p.Version != "20.1.0" {
		t.Fatalf("%+v", p)
	}
	if p, ok = FromCPE(`cpe:2.3:a:acme:a\:b:*:*:*:*:*:*:*:*`); !ok || p.Key != "cpe/acme/a:b" || p.Version != "" {
		t.Fatalf("%+v", p)
	}
	for _, raw := range []string{"cpe:2.3:h:acme:box:-:*:*:*:*:*:*:*", "cpe:/a:acme:old:1", "cpe:2.3:a:*:x:1:*:*:*:*:*:*:*", ""} {
		if _, ok := FromCPE(raw); ok {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestCheck(t *testing.T) {
	const maven, deb, cpe = "maven/org.example/ledger", "deb/debian/openssl", "cpe/nodejs/node.js"
	fixed := []Span{{From: "0", Before: "1.5", Status: Affected}}
	branches := []Span{{From: "2.0", Before: "2.5.1", Status: Affected}, {From: "3.0", Through: "3.1.1", Status: Affected}}
	for _, c := range []struct {
		key, version string
		spans        []Span
		otherwise    string
		want         string
	}{
		{maven, "1.4", fixed, Unaffected, Affected},
		{maven, "1.5", fixed, Unaffected, Unaffected},
		{maven, "1.5-SNAPSHOT", fixed, Unaffected, Affected},
		{maven, "1.10", fixed, Unaffected, Unaffected},
		{maven, "2.5.0", branches, Unaffected, Affected},
		{maven, "2.6", branches, Unaffected, Unaffected},
		{maven, "3.1.1", branches, Unaffected, Affected},
		{maven, "3.1.2", branches, Unaffected, Unaffected},
		{maven, "9", []Span{{Exact: "1.4", Status: Affected}}, Unknown, Unknown},
		{maven, "1.4", []Span{{From: "1", Status: Affected}, {Exact: "1.4", Status: Unaffected}}, Unknown, Unaffected},
		{deb, "3.0.11-1~deb12u2", []Span{{From: "0", Before: "3.0.14-1~deb12u2", Status: Affected}}, Unaffected, Affected},
		{deb, "1:1.0", []Span{{From: "0", Before: "3.0", Status: Affected}}, Unaffected, Unaffected},
		{cpe, "20.1.0", []Span{{After: "20.1.0", Before: "20.2.0", Status: Affected}}, Unaffected, Unaffected},
		{cpe, "20.1.1", []Span{{After: "20.1.0", Before: "20.2.0", Status: Affected}}, Unaffected, Affected},
	} {
		got, _, err := Check(c.key, c.version, c.spans, c.otherwise)
		if err != nil || got != c.want {
			t.Errorf("%s %s: got %s, %v", c.key, c.version, got, err)
		}
	}
	if _, span, _ := Check(maven, "1.6", fixed, Unaffected); span == nil || span.Before != "1.5" {
		t.Error("an exclusion should name the fixed version")
	}
	for _, c := range []struct{ key, version string }{
		{maven, "${project.version}"}, {maven, "^1.2"}, {maven, ""}, {maven, "latest"}, {cpe, "8u392"},
	} {
		if got, _, err := Check(c.key, c.version, fixed, Unaffected); !errors.Is(err, ErrIncomparable) || got != Unknown {
			t.Errorf("%q must stay unknown, got %s %v", c.version, got, err)
		}
	}
}
