// Package inventory imports CycloneDX files and keeps every revision of a
// build's components and dependencies. Its data never leaves the company.
package inventory

import (
	"encoding/json"
	"slices"
	"strings"

	"pointer/server/internal/coordinate"
	"pointer/server/internal/identity"
)

const (
	maxComponents = 50_000
	maxEdges      = 500_000
	maxText       = 2_000
)

var (
	errFormat    = identity.Problem{Status: 422, Code: "sbom_format", Message: "檔案不是完整的 CycloneDX JSON。"}
	errVersion   = identity.Problem{Status: 422, Code: "sbom_version", Message: "只支援 CycloneDX 1.6 與 1.7。"}
	errStructure = identity.Problem{Status: 422, Code: "sbom_structure", Message: "清冊結構不完整，請確認元件的類型、名稱與識別碼。"}
	errReference = identity.Problem{Status: 422, Code: "sbom_reference", Message: "相依關係引用了清冊中不存在或重複的元件。"}
	errSize      = identity.Problem{Status: 413, Code: "sbom_too_large", Message: "清冊超過允許的大小或元件數量。"}
)

type externalReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type sourceComponent struct {
	Ref                string              `json:"bom-ref"`
	Type               string              `json:"type"`
	Group              string              `json:"group"`
	Name               string              `json:"name"`
	Version            string              `json:"version"`
	PURL               string              `json:"purl"`
	CPE                string              `json:"cpe"`
	Components         []sourceComponent   `json:"components"`
	ExternalReferences []externalReference `json:"externalReferences"`
	Properties         []property          `json:"properties"`
}

// source reads the source package that Trivy or Syft notes beside a binary
// package. Trivy splits the version, Syft keeps it whole.
func (c *sourceComponent) source() (name, version string) {
	values := map[string]string{}
	for _, p := range c.Properties {
		if valid(p.Value) {
			values[p.Name] = strings.TrimSpace(p.Value)
		}
	}
	const trivy, syft = "aquasecurity:trivy:Src", "syft:metadata:"
	if name = values[trivy+"Name"]; name != "" {
		if version = values[trivy+"Version"]; version != "" {
			if epoch := values[trivy+"Epoch"]; epoch != "" {
				version = epoch + ":" + version
			}
			if release := values[trivy+"Release"]; release != "" {
				version += "-" + release
			}
		}
		return name, version
	}
	if name = values[syft+"source"]; name != "" {
		return name, values[syft+"sourceVersion"]
	}
	return values[syft+"originPackage"], ""
}

type sourceService struct {
	Ref      string          `json:"bom-ref"`
	Services []sourceService `json:"services"`
}

type sourceDocument struct {
	Format   string `json:"bomFormat"`
	Spec     string `json:"specVersion"`
	Serial   string `json:"serialNumber"`
	Metadata struct {
		Component  *sourceComponent `json:"component"`
		Properties []property       `json:"properties"`
	} `json:"metadata"`
	Components   []sourceComponent `json:"components"`
	Services     []sourceService   `json:"services"`
	Dependencies []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	} `json:"dependencies"`
	Compositions []struct {
		Aggregate string `json:"aggregate"`
	} `json:"compositions"`
}

type component struct {
	category, kind, name, version, purl string
	identity, packageKey, productKey    string
	release, matchVersion               string
	depth                               int
	declared, unsourced                 bool
}

type sbomMetadata struct {
	buildID, version, imageDigest, repoURL, commitSHA, branch, sourceProvider string
}

// document is a checked inventory. Edges refer to positions in components.
type document struct {
	spec, serial string
	meta         sbomMetadata
	components   []component
	edges        [][2]int
	coverage     []coverage
}

// coverage says how far one of the five component classes was supplied. State
// is listed, partial or unknown. An unknown class must never read as safe.
type coverage struct {
	Category string `json:"category"`
	State    string `json:"state"`
	Count    int    `json:"count"`
	Gaps     []gap  `json:"gaps"`
}

type gap struct {
	Code  string `json:"code"`
	Count int    `json:"count,omitempty"`
}

var kinds = []string{"application", "framework", "library", "container", "platform", "operating-system", "device",
	"device-driver", "firmware", "file", "machine-learning-model", "data", "cryptographic-asset"}

// parse accepts the file as a whole or not at all.
func parse(data []byte) (*document, error) {
	var in sourceDocument
	// The upload is already buffered for storage. Unmarshal validates the
	// entire input without a second decoder buffer for the full document.
	if json.Unmarshal(data, &in) != nil || in.Format != "CycloneDX" {
		return nil, errFormat
	}
	if in.Spec != "1.6" && in.Spec != "1.7" {
		return nil, errVersion
	}
	d := &document{spec: in.Spec, serial: in.Serial, meta: extractMetadata(&in)}
	if !valid(in.Serial) {
		return nil, errStructure
	}
	capacity := min(len(in.Components)+1, maxComponents)
	d.components = make([]component, 0, capacity)
	refs := make(map[string]int, capacity)
	var walk func(items []sourceComponent) error
	walk = func(items []sourceComponent) error {
		for i := range items {
			if err := d.add(&items[i], refs); err != nil {
				return err
			}
			if err := walk(items[i].Components); err != nil {
				return err
			}
		}
		return nil
	}
	root := in.Metadata.Component
	if root != nil {
		if err := d.add(root, refs); err != nil {
			return nil, err
		}
		if err := walk(root.Components); err != nil {
			return nil, err
		}
	}
	if err := walk(in.Components); err != nil {
		return nil, err
	}
	if len(d.components) == 0 {
		return nil, errStructure
	}
	var services func([]sourceService) error
	services = func(items []sourceService) error {
		for _, s := range items {
			if s.Ref != "" {
				if _, used := refs[s.Ref]; used {
					return errReference
				}
				refs[s.Ref] = -1
			}
			if err := services(s.Services); err != nil {
				return err
			}
		}
		return nil
	}
	if err := services(in.Services); err != nil {
		return nil, err
	}
	if err := d.link(&in, refs); err != nil {
		return nil, err
	}
	d.classify(root != nil)
	declared := !slices.ContainsFunc(in.Compositions, func(c struct {
		Aggregate string `json:"aggregate"`
	}) bool {
		return strings.HasPrefix(c.Aggregate, "incomplete") || c.Aggregate == "unknown"
	})
	d.measure(root != nil, len(in.Dependencies) > 0, declared)
	return d, nil
}

func firstProperty(props []property, keys ...string) string {
	for _, key := range keys {
		for _, p := range props {
			if p.Name == key {
				if v := strings.TrimSpace(p.Value); v != "" {
					return v
				}
			}
		}
	}
	return ""
}

func extractMetadata(in *sourceDocument) sbomMetadata {
	props := in.Metadata.Properties
	m := sbomMetadata{
		buildID:        firstProperty(props, "pointer:buildId", "buildId", "ci:buildId"),
		version:        firstProperty(props, "pointer:version", "buildVersion"),
		imageDigest:    firstProperty(props, "pointer:imageDigest", "imageDigest"),
		repoURL:        firstProperty(props, "pointer:repoUrl", "cdx:git:remote", "git:remote", "vcs:url", "repoUrl"),
		commitSHA:      firstProperty(props, "pointer:commitSha", "cdx:git:commit", "git:commit", "vcs:commit", "commitSha"),
		branch:         firstProperty(props, "pointer:branch", "cdx:git:branch", "git:branch", "vcs:branch", "branch"),
		sourceProvider: firstProperty(props, "pointer:sourceProvider", "sourceProvider"),
	}
	if root := in.Metadata.Component; root != nil {
		if m.version == "" {
			m.version = strings.TrimSpace(root.Version)
		}
		if m.repoURL == "" {
			for _, ref := range root.ExternalReferences {
				if ref.Type == "vcs" {
					if u := strings.TrimSpace(ref.URL); u != "" {
						m.repoURL = u
						break
					}
				}
			}
		}
	}
	return m
}

func valid(values ...string) bool {
	return !slices.ContainsFunc(values, func(v string) bool { return len(v) > maxText || strings.ContainsRune(v, 0) })
}

func (d *document) add(in *sourceComponent, refs map[string]int) error {
	name := strings.TrimSpace(in.Name)
	if name == "" || !slices.Contains(kinds, in.Type) || !valid(in.Ref, in.Group, in.Name, in.Version, in.PURL, in.CPE) {
		return errStructure
	}
	if len(d.components) == maxComponents {
		return errSize
	}
	if in.Ref != "" {
		if _, used := refs[in.Ref]; used {
			return errReference
		}
		refs[in.Ref] = len(d.components)
	}
	c := component{kind: in.Type, name: name, version: strings.TrimSpace(in.Version), purl: in.PURL, depth: -1}
	if in.Group != "" {
		c.name = strings.TrimSpace(in.Group) + "/" + name
	}
	c.matchVersion = c.version
	if in.PURL != "" {
		// An unreadable coordinate stays visible but cannot take part in matching.
		if p, err := coordinate.FromPURL(in.PURL); err == nil {
			if strings.HasPrefix(p.Key, "deb/") || strings.HasPrefix(p.Key, "apk/") {
				if !p.Sourced {
					p = p.From(in.source())
				}
				// Advisories name source packages, so a binary name may match nothing.
				c.unsourced = !p.Sourced
			}
			c.packageKey, c.release = p.Key, p.Release
			if p.Version != "" {
				c.matchVersion = p.Version
			}
		}
	}
	if in.CPE != "" {
		if p, ok := coordinate.FromCPE(in.CPE); ok {
			c.productKey = p.Key
			if c.matchVersion == "" {
				c.matchVersion = p.Version
			}
		}
	}
	switch {
	case c.packageKey != "":
		c.identity = c.packageKey
	case c.productKey != "":
		c.identity = c.productKey
	default:
		c.identity = "name/" + strings.ToLower(c.name)
	}
	d.components = append(d.components, c)
	return nil
}

func (d *document) link(in *sourceDocument, refs map[string]int) error {
	declared, seen := map[string]bool{}, map[[2]int]bool{}
	for _, item := range in.Dependencies {
		parent, ok := refs[item.Ref]
		if !ok || declared[item.Ref] {
			return errReference
		}
		declared[item.Ref] = true
		if parent >= 0 {
			d.components[parent].declared = true
		}
		for _, ref := range item.DependsOn {
			child, ok := refs[ref]
			if !ok {
				return errReference
			}
			edge := [2]int{parent, child}
			if parent < 0 || child < 0 || parent == child || seen[edge] {
				continue
			}
			if len(d.edges) == maxEdges {
				return errSize
			}
			seen[edge] = true
			d.edges = append(d.edges, edge)
		}
	}
	return nil
}

var runtimes = []string{"generic/node", "generic/nodejs", "generic/node.js", "generic/openjdk", "generic/java", "generic/jdk",
	"generic/jre", "generic/temurin", "generic/go", "generic/python", "generic/php", "generic/ruby", "generic/dotnet", "golang/stdlib"}

// classify finds the shortest distance from the described application, then
// sorts each component into the class that the coverage report uses.
func (d *document) classify(rooted bool) {
	children := make([][]int, len(d.components))
	for _, e := range d.edges {
		children[e[0]] = append(children[e[0]], e[1])
	}
	if rooted {
		d.components[0].depth = 0
		for queue := []int{0}; len(queue) > 0; queue = queue[1:] {
			for _, child := range children[queue[0]] {
				if d.components[child].depth < 0 {
					d.components[child].depth = d.components[queue[0]].depth + 1
					queue = append(queue, child)
				}
			}
		}
	}
	for i := range d.components {
		c := &d.components[i]
		ecosystem, _, _ := strings.Cut(c.packageKey, "/")
		switch {
		case rooted && i == 0:
			c.category = "subject"
		case c.kind == "container" || ecosystem == "oci" || ecosystem == "docker":
			c.category = "base_image"
		case c.kind == "operating-system" || slices.Contains([]string{"deb", "apk", "rpm", "alpm"}, ecosystem):
			c.category = "os"
		case c.kind == "platform" || slices.Contains(runtimes, c.packageKey) || c.packageKey == "" && runtimeProduct(c):
			c.category = "runtime"
		case c.depth == 1:
			c.category = "direct"
		case c.depth > 1:
			c.category = "indirect"
		default:
			c.category = "unlinked"
		}
	}
}

func runtimeProduct(c *component) bool {
	products := []string{"cpe/nodejs/node.js", "cpe/oracle/jdk", "cpe/oracle/jre", "cpe/oracle/openjdk", "cpe/eclipse/temurin",
		"cpe/golang/go", "cpe/python/python", "cpe/php/php", "cpe/ruby-lang/ruby", "cpe/microsoft/.net"}
	return slices.Contains(products, c.productKey) || c.productKey == "" &&
		slices.Contains(runtimes, "generic/"+strings.ToLower(c.name))
}

// measure reports what the file left out. CycloneDX treats a component that is
// missing from the dependency list as having unknown dependencies.
func (d *document) measure(rooted, graph, complete bool) {
	type tally struct{ count, noVersion, noIdentity, noRelease, noSource, noDependencies int }
	tallies := map[string]*tally{}
	for _, name := range []string{"base_image", "os", "runtime", "direct", "indirect", "unlinked", "subject"} {
		tallies[name] = &tally{}
	}
	for i := range d.components {
		c := &d.components[i]
		t := tallies[c.category]
		t.count++
		if !coordinate.Digits(c.matchVersion) && c.category != "base_image" {
			t.noVersion++
		}
		if c.packageKey == "" && c.productKey == "" {
			t.noIdentity++
		}
		if c.category == "os" && c.release == "" && c.kind != "operating-system" {
			t.noRelease++
		}
		if c.unsourced {
			t.noSource++
		}
		if !c.declared {
			t.noDependencies++
		}
	}
	for _, name := range []string{"base_image", "os", "runtime", "direct", "indirect"} {
		t := tallies[name]
		out := coverage{Category: name, State: "listed", Count: t.count, Gaps: []gap{}}
		note := func(code string, count int, relevant bool) {
			if relevant {
				out.Gaps = append(out.Gaps, gap{code, count})
				out.State = "partial"
			}
		}
		note("missing_version", t.noVersion, t.noVersion > 0)
		note("missing_identity", t.noIdentity, t.noIdentity > 0)
		note("missing_release", t.noRelease, t.noRelease > 0)
		note("missing_source_package", t.noSource, t.noSource > 0)
		switch name {
		case "direct", "indirect":
			unlinked := tallies["unlinked"].count
			note("unlinked_components", unlinked, unlinked > 0)
			note("declared_incomplete", 0, !complete)
			undeclared := tallies["direct"].noDependencies + tallies["indirect"].noDependencies
			note("undeclared_dependencies", undeclared, name == "indirect" && undeclared > 0)
			if !rooted || !graph || !d.components[0].declared {
				out.State = "unknown"
				out.Gaps = append(out.Gaps, gap{Code: "no_dependency_graph"})
			}
		default:
			if t.count == 0 {
				out.State = "unknown"
				out.Gaps = append(out.Gaps, gap{Code: "not_listed"})
			}
		}
		d.coverage = append(d.coverage, out)
	}
}
