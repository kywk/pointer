// Command release-trust checks detached approvals before any candidate code runs.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const domain = "Pointer/release/v1\x00"
const limit = 1 << 20

type object = map[string]any

var id = regexp.MustCompile("^[A-Za-z0-9_.-]{1,128}$")
var digest = regexp.MustCompile("^[0-9a-f]{64}$")

func must(ok bool, reason string) {
	if !ok {
		panic(reason)
	}
}
func read(name string) []byte {
	f, err := os.Open(name)
	must(err == nil, "file")
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	must(err == nil && len(b) <= limit, "size")
	return b
}

// Parse once with exact, unique keys. No case folding or last-value wins.
func value(d *json.Decoder, depth int) any {
	must(depth < 8, "depth")
	t, err := d.Token()
	must(err == nil, "json")
	switch t {
	case json.Delim('{'):
		o := object{}
		for d.More() {
			k, err := d.Token()
			must(err == nil, "key")
			_, exists := o[k.(string)]
			must(!exists, "duplicate")
			o[k.(string)] = value(d, depth+1)
		}
		t, err = d.Token()
		must(err == nil && t == json.Delim('}'), "object")
		return o
	case json.Delim('['):
		var a []any
		for d.More() {
			a = append(a, value(d, depth+1))
		}
		t, err = d.Token()
		must(err == nil && t == json.Delim(']'), "array")
		return a
	}
	return t
}
func fields(o object, keys string) {
	names := strings.Fields(keys)
	must(len(o) == len(names), "fields")
	for _, k := range names {
		v, ok := o[k]
		must(ok && v != nil, "field")
	}
}
func parse(b []byte, keys string) object {
	must(utf8.Valid(b), "UTF8")
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	o := value(d, 0).(object)
	_, err := d.Token()
	must(err == io.EOF, "trailing")
	fields(o, "format "+keys)
	must(o["format"] == json.Number("1"), "format")
	return o
}
func instant(v any) time.Time {
	s := v.(string)
	t, err := time.Parse(time.RFC3339, s)
	must(err == nil && strings.HasSuffix(s, "Z"), "UTC")
	return t
}
func valid(o object, now time.Time) {
	must(!now.Before(instant(o["start"])) && now.Before(instant(o["expires"])), "expired")
}

const target = "purpose environment host project topology database config secrets"

func verify(raw, sig, trust, host []byte, now time.Time) object {
	h := parse(host, target+" minimum clock")
	t := parse(trust, "version start expires keys")
	a := parse(raw, target+" id candidate evidence signer start expires previous compatibility")
	clock := now.Sub(instant(h["clock"]))
	must(clock >= 0 && clock <= 5*time.Minute, "clock")
	n, err := t["version"].(json.Number).Int64()
	must(err == nil, "version")
	min, err := h["minimum"].(json.Number).Int64()
	must(err == nil && min > 0 && n >= min, "downgrade")
	valid(t, now)
	valid(a, now)
	for _, key := range strings.Fields(target + " id signer") {
		must(id.MatchString(a[key].(string)), "identifier")
	}
	for _, key := range strings.Fields(target) {
		must(h[key] == a[key], "target")
	}
	for _, key := range []string{"config", "candidate", "evidence"} {
		must(digest.MatchString(a[key].(string)), "digest")
	}
	switch a["purpose"] {
	case "sit", "production":
		must(a["purpose"] == a["environment"] && a["previous"] == "" && a["compatibility"] == "", "purpose")
	case "rollback":
		must(id.MatchString(a["previous"].(string)) && a["compatibility"] == "unchanged-compatible", "rollback")
	default:
		panic("purpose")
	}
	seen := map[string]bool{}
	var fingerprint string
	for _, entry := range t["keys"].([]any) {
		k := entry.(object)
		fields(k, "id purpose public fingerprint revoked")
		name := k["id"].(string)
		must(!seen[name], "duplicate signer")
		seen[name] = true
		if name != a["signer"] {
			continue
		}
		must(k["purpose"] == a["purpose"] && k["revoked"] == "", "revoked or wrong purpose")
		pub, err := hex.DecodeString(k["public"].(string))
		must(err == nil && len(pub) == ed25519.PublicKeySize, "key")
		fingerprint = fmt.Sprintf("%x", sha256.Sum256(pub))
		must(fingerprint == k["fingerprint"], "fingerprint")
		must(ed25519.Verify(pub, append([]byte(domain), raw...), sig), "signature")
	}
	must(fingerprint != "", "signer")
	return object{"id": a["id"], "candidate": a["candidate"], "evidence": a["evidence"], "version": n, "fingerprint": fingerprint, "approval": fmt.Sprintf("%x", sha256.Sum256(raw)), "previous": a["previous"]}
}
func main() {
	defer func() {
		if r := recover(); r != nil {
			reason, ok := r.(string)
			if !ok {
				reason = "format"
			}
			fmt.Fprintln(os.Stderr, "denied", reason)
			os.Exit(1)
		}
	}()
	must(len(os.Args) == 5, "arguments")
	out := verify(read(os.Args[1]), read(os.Args[2]), read(os.Args[3]), read(os.Args[4]), time.Now().UTC())
	must(json.NewEncoder(os.Stdout).Encode(out) == nil, "output")
}
