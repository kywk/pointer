package inventory

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"pointer/server/internal/identity"
)

// sample describes a payment service whose web package pulls in the ledger.
func sample(spec, ledger string) string {
	return fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":%q,"serialNumber":"urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79","version":1,
 "metadata":{"component":{"bom-ref":"app","type":"application","name":"payment","version":"1.0"}},
 "components":[
  {"bom-ref":"base","type":"container","name":"eclipse-temurin","version":"21-jre","purl":"pkg:oci/eclipse-temurin@sha256%%3Aabc"},
  {"bom-ref":"ssl","type":"library","name":"libssl3","version":"3.0.15-1","purl":"pkg:deb/debian/libssl3@3.0.15-1?distro=debian-12&upstream=openssl"},
  {"bom-ref":"jre","type":"platform","name":"openjdk","version":"21.0.5","cpe":"cpe:2.3:a:oracle:openjdk:21.0.5:*:*:*:*:*:*:*"},
  {"bom-ref":"web","type":"framework","group":"org.example","name":"web","version":"3.1","purl":"pkg:maven/org.example/web@3.1"},
  {"bom-ref":"ledger","type":"library","group":"org.example","name":"ledger","version":%q,"purl":"pkg:maven/org.example/ledger@%s"}],
 "dependencies":[{"ref":"app","dependsOn":["web"]},{"ref":"web","dependsOn":["ledger"]},{"ref":"ledger","dependsOn":[]}]}`, spec, ledger, ledger)
}

func states(d *document) string {
	var out []string
	for _, c := range d.coverage {
		text := c.Category + "=" + c.State
		for _, g := range c.Gaps {
			text += "/" + g.Code
		}
		out = append(out, text)
	}
	return strings.Join(out, " ")
}

func TestParseClassifiesBothVersions(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		d, err := parse([]byte(sample(spec, "1.4")))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, c := range d.components {
			got = append(got, fmt.Sprintf("%s:%s:%s:%s:%d", c.category, c.identity, c.matchVersion, c.release, c.depth))
		}
		want := "subject:name/payment:1.0::0 base_image:oci/eclipse-temurin:sha256:abc::-1 os:deb/debian/openssl:3.0.15-1:12:-1 " +
			"runtime:cpe/oracle/openjdk:21.0.5::-1 direct:maven/org.example/web:3.1::1 indirect:maven/org.example/ledger:1.4::2"
		if s := strings.Join(got, " "); s != want {
			t.Errorf("%s\n got %s\nwant %s", spec, s, want)
		}
		if s := states(d); s != "base_image=listed os=listed runtime=listed direct=listed indirect=listed" {
			t.Error(s)
		}
	}
}

func TestCoverageNamesTheGaps(t *testing.T) {
	bare := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"ledger"}]}`
	d, err := parse([]byte(bare))
	if err != nil {
		t.Fatal(err)
	}
	if s := states(d); s != "base_image=unknown/not_listed os=unknown/not_listed runtime=unknown/not_listed "+
		"direct=unknown/unlinked_components/no_dependency_graph indirect=unknown/unlinked_components/no_dependency_graph" {
		t.Error(s)
	}
	partial := strings.Replace(sample("1.7", ""), `,{"ref":"ledger","dependsOn":[]}`, "", 1)
	partial = strings.Replace(partial, `"dependencies"`, `"compositions":[{"aggregate":"incomplete_first_party_only"}],"dependencies"`, 1)
	if d, err = parse([]byte(partial)); err != nil {
		t.Fatal(err)
	}
	if s := states(d); !strings.HasSuffix(s, "direct=partial/declared_incomplete indirect=partial/missing_version/declared_incomplete/undeclared_dependencies") {
		t.Error(s)
	}
}

func TestSourcePackageComesFromPURLOrTool(t *testing.T) {
	const listed, missing = "os=listed", "os=partial/missing_source_package"
	property := func(name, value string) string { return fmt.Sprintf(`{"name":%q,"value":%q}`, name, value) }
	for name, c := range map[string]struct{ purl, properties, key, version, os string }{
		"upstream": {"pkg:deb/debian/libssl3@3.0.15-1?distro=debian-12&upstream=openssl", "", "deb/debian/openssl", "3.0.15-1", listed},
		"Trivy": {"pkg:deb/debian/libssl3@3.0.15-1%2Bb1?distro=debian-12", property("aquasecurity:trivy:SrcName", "openssl") + "," +
			property("aquasecurity:trivy:SrcVersion", "3.0.15") + "," + property("aquasecurity:trivy:SrcRelease", "1") + "," +
			property("aquasecurity:trivy:SrcEpoch", "1"), "deb/debian/openssl", "1:3.0.15-1", listed},
		"Syft deb": {"pkg:deb/debian/libssl3@3.0.15-1%2Bb1?distro=debian-12", property("syft:metadata:source", "openssl") + "," +
			property("syft:metadata:sourceVersion", "3.0.15-1"), "deb/debian/openssl", "3.0.15-1", listed},
		"Syft apk": {"pkg:apk/alpine/libssl3@3.3.2-r1?distro=alpine-3.20", property("syft:metadata:originPackage", "openssl"),
			"apk/alpine/openssl", "3.3.2-r1", listed},
		"none": {"pkg:deb/debian/libssl3@3.0.15-1?distro=debian-12", "", "deb/debian/libssl3", "3.0.15-1", missing},
		"rpm":  {"pkg:rpm/redhat/openssl-libs@3.0.7-1?distro=rhel-9&epoch=1", "", "rpm/redhat/openssl-libs", "1:3.0.7-1", "os=partial/missing_release"},
	} {
		d, err := parse([]byte(fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"libssl3","purl":%q,"properties":[%s]}]}`,
			c.purl, c.properties)))
		if err != nil {
			t.Fatal(name, err)
		}
		if got := d.components[0]; got.packageKey != c.key || got.matchVersion != c.version {
			t.Errorf("%s: %s %s", name, got.packageKey, got.matchVersion)
		}
		if s := strings.Fields(states(d))[1]; s != c.os {
			t.Errorf("%s: %s, want %s", name, s, c.os)
		}
	}
}

func TestParseRejects(t *testing.T) {
	good := sample("1.6", "1.4")
	for name, test := range map[string]struct {
		body string
		want identity.Problem
	}{
		"not JSON":       {"<bom/>", errFormat},
		"cut off":        {good[:len(good)-2], errFormat},
		"trailing data":  {good + "{}", errFormat},
		"other format":   {`{"spdxVersion":"SPDX-2.3"}`, errFormat},
		"old version":    {strings.Replace(good, `"1.6"`, `"1.5"`, 1), errVersion},
		"wrong type":     {strings.Replace(good, `"name":"web"`, `"name":7`, 1), errFormat},
		"no name":        {strings.Replace(good, `"name":"web"`, `"name":" "`, 1), errStructure},
		"unknown kind":   {strings.Replace(good, `"framework"`, `"gadget"`, 1), errStructure},
		"empty":          {`{"bomFormat":"CycloneDX","specVersion":"1.7"}`, errStructure},
		"NUL":            {strings.Replace(good, `"name":"web"`, `"name":"we\u0000b"`, 1), errStructure},
		"duplicate ref":  {strings.Replace(good, `"bom-ref":"ledger"`, `"bom-ref":"web"`, 1), errReference},
		"dangling ref":   {strings.Replace(good, `"dependsOn":["ledger"]`, `"dependsOn":["gone"]`, 1), errReference},
		"declared twice": {strings.Replace(good, `{"ref":"ledger","dependsOn":[]}`, `{"ref":"web"}`, 1), errReference},
		"too many":       {`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[` + strings.Repeat(`{"type":"file","name":"f"},`, maxComponents) + `{"type":"file","name":"f"}]}`, errSize},
	} {
		if _, err := parse([]byte(test.body)); !errors.Is(err, test.want) {
			t.Errorf("%s: %v, want %v", name, err, test.want)
		}
	}
	// Cycles are legal in a dependency graph and must not loop.
	if _, err := parse([]byte(strings.Replace(good, `"ref":"ledger","dependsOn":[]`, `"ref":"ledger","dependsOn":["app","ledger","web"]`, 1))); err != nil {
		t.Error(err)
	}
}

func TestExtractMetadataFallbacks(t *testing.T) {
	raw := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.6",
		"serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
		"metadata": {
			"properties": [
				{"name": "ci:buildId", "value": "fallback-build"},
				{"name": "pointer:buildId", "value": "  preferred-build  "},
				{"name": "buildVersion", "value": "1.2.3"},
				{"name": "cdx:git:remote", "value": "https://github.com/org/repo.git"},
				{"name": "vcs:commit", "value": "0123456789abcdef0123456789abcdef01234567"},
				{"name": "git:branch", "value": "main"},
				{"name": "sourceProvider", "value": "github"},
				{"name": "imageDigest", "value": "sha256:0000000000000000000000000000000000000000000000000000000000000001"}
			],
			"component": {
				"bom-ref": "app",
				"type": "application",
				"name": "payment",
				"version": "0.9.0",
				"externalReferences": [
					{"type": "website", "url": "https://example.com"},
					{"type": "vcs", "url": "https://gitlab.example.com/org/ignored"}
				]
			}
		}
	}`
	d, err := parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if d.meta.buildID != "preferred-build" {
		t.Errorf("buildID=%q", d.meta.buildID)
	}
	if d.meta.version != "1.2.3" {
		t.Errorf("version=%q", d.meta.version)
	}
	if d.meta.repoURL != "https://github.com/org/repo.git" {
		t.Errorf("repoURL=%q", d.meta.repoURL)
	}
	if d.meta.commitSHA != "0123456789abcdef0123456789abcdef01234567" {
		t.Errorf("commitSHA=%q", d.meta.commitSHA)
	}
	if d.meta.branch != "main" {
		t.Errorf("branch=%q", d.meta.branch)
	}
	if d.meta.sourceProvider != "github" {
		t.Errorf("sourceProvider=%q", d.meta.sourceProvider)
	}
	if d.meta.imageDigest != "sha256:0000000000000000000000000000000000000000000000000000000000000001" {
		t.Errorf("imageDigest=%q", d.meta.imageDigest)
	}

	// Fallback to metadata.component.version and externalReferences[type=vcs] when properties omit them.
	extOnly := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.7",
		"metadata": {
			"properties": [{"name": "pointer:buildId", "value": ""}],
			"component": {
				"bom-ref": "app",
				"type": "application",
				"name": "payment",
				"version": " 2.0.0 ",
				"externalReferences": [
					{"type": "documentation", "url": "https://docs.example.com"},
					{"type": "vcs", "url": " ssh://git@git.example.com/org/app.git "}
				]
			}
		}
	}`
	d, err = parse([]byte(extOnly))
	if err != nil {
		t.Fatal(err)
	}
	if d.meta.buildID != "" || d.meta.version != "2.0.0" || d.meta.repoURL != "ssh://git@git.example.com/org/app.git" {
		t.Fatalf("unexpected fallback meta: %+v", d.meta)
	}
}
