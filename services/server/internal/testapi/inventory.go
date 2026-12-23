package testapi

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"slices"
	"strings"
)

// Import uploads the inventory of a build. Each part is a component such as
// "ledger@1.4", or a dependency such as "web@2.0>ledger@1.4". The application
// itself is "app". Without any dependency, the file states no graph at all.
func (c *Client) Import(service int64, build string, parts ...string) {
	c.t.Helper()
	type node = map[string]any
	components, edges := []node{}, map[string][]string{}
	seen := []string{"app"}
	for _, part := range parts {
		names := strings.Split(part, ">")
		for _, name := range names {
			if slices.Contains(seen, name) {
				continue
			}
			seen = append(seen, name)
			product, version, _ := strings.Cut(name, "@")
			components = append(components, node{"bom-ref": name, "type": "library", "group": "org.example", "name": product, "version": version, "purl": "pkg:maven/org.example/" + name})
		}
		if len(names) == 2 {
			edges[names[0]] = append(edges[names[0]], names[1])
		}
	}
	file := node{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components,
		"metadata": node{"component": node{"bom-ref": "app", "type": "application", "name": build}}}
	if len(edges) > 0 {
		graph := []node{}
		for _, name := range seen {
			graph = append(graph, node{"ref": name, "dependsOn": append([]string{}, edges[name]...)})
		}
		file["dependencies"] = graph
	}
	content, _ := json.Marshal(file)
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	form.WriteField("buildId", build)
	form.WriteField("version", strings.TrimLeft(build, "abcdefghijklmnopqrstuvwxyz"))
	out, _ := form.CreateFormFile("file", "bom.json")
	out.Write(content)
	form.Close()
	c.Do("POST", fmt.Sprintf("services/%d/sboms", service), Upload{Type: form.FormDataContentType(), Body: body.Bytes()}, 202, "Idempotency-Key", rand.Text())
}
