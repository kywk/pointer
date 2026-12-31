package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"
)

func encode(o object) []byte {
	b, err := json.Marshal(o)
	if err != nil {
		panic(err)
	}
	return b
}
func TestApproval(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	h := object{"format": 1, "purpose": "sit", "host": "one", "project": "pointer", "topology": "external-all", "database": "test", "environment": "sit", "config": strings.Repeat("a", 64), "secrets": "vault-v1"}
	a := maps.Clone(h)
	h["clock"] = now
	h["minimum"] = 2
	maps.Copy(a, object{"start": now, "expires": now.Add(time.Hour), "id": "trial", "signer": "qa", "candidate": h["config"], "evidence": h["config"], "previous": "", "compatibility": ""})
	key := object{"purpose": "sit", "id": "qa", "revoked": "", "public": fmt.Sprintf("%x", pub), "fingerprint": fmt.Sprintf("%x", sha256.Sum256(pub))}
	trust := object{"format": 1, "version": 2, "start": now, "expires": a["expires"], "keys": []object{key}}
	raw := encode(a)
	sig := ed25519.Sign(priv, append([]byte(domain), raw...))
	verify(raw, sig, encode(trust), encode(h), now)
	reject := func(name string, b []byte) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("accepted %s", name)
			}
		}()
		verify(b, sig, encode(trust), encode(h), now)
	}
	reject("spacing", append(raw, ' '))
	reject("duplicate", append([]byte(`{"id":"trial",`), raw[1:]...))
	for _, c := range []struct {
		o object
		k string
		v any
	}{
		{key, "revoked", now}, {key, "purpose", "production"}, {trust, "version", 1}, {trust, "expires", now}, {h, "clock", now.Add(-time.Hour)}, {h, "purpose", "production"}, {h, "host", "other"}, {h, "config", strings.Repeat("b", 64)},
	} {
		old := c.o[c.k]
		c.o[c.k] = c.v
		reject(c.k, raw)
		c.o[c.k] = old
	}
}
