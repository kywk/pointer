// Package artifact defines the identity shared by builds and deployment reports.
package artifact

import "regexp"

var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Normalize accepts missing evidence for legacy inventories and manual reports.
func Normalize(image, kind, digest string) (string, string, bool) {
	if kind == "" && digest == "" {
		if image == "" {
			return "", "", true
		}
		kind, digest = "image", image
	}
	switch kind {
	case "image":
		if image != "" && image != digest {
			return "", "", false
		}
	case "jar", "war", "archive", "package", "binary":
		if image != "" {
			return "", "", false
		}
	default:
		return "", "", false
	}
	return kind, digest, digestPattern.MatchString(digest)
}
