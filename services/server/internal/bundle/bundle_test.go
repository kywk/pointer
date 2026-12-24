package bundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestBytesSurviveTheFile(t *testing.T) {
	open, key, _ := ed25519.GenerateKey(rand.Reader)
	want := []Document{{ID: "1", Raw: []byte("{\n \"a\": \"<b> 漏洞 \u2028\"}\r\n")}, {ID: "2", Raw: []byte{0xff, 0, '"'}, Withdrawn: true, Modified: time.Unix(5, 6).UTC()}, {ID: "3", Raw: []byte("{}")}}
	var out bytes.Buffer
	w := NewWriter(&out, Manifest{ID: "x", Series: "s", Version: 2, Base: 1, CreatedAt: time.Now().UTC()})
	for _, part := range [][]Document{want, nil} {
		if err := w.Source(Source{Name: "n", Kind: "osv", Position: []byte("{}")}); err != nil {
			t.Fatal(err)
		}
		for _, d := range part {
			if err := w.Add(d); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := w.Close(key); err != nil {
		t.Fatal(err)
	}
	r, err := Open(bytes.NewReader(out.Bytes()), int64(out.Len()), func(f string) (ed25519.PublicKey, error) {
		if f != Fingerprint(open) {
			t.Error(f)
		}
		return open, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = r.Verify(t.Context()); err != nil {
		t.Fatal(err)
	}
	var got []Document
	for _, s := range r.Manifest.Sources {
		if err = r.Each(s, 2, func(d []Document) error { got = append(got, slices.Clone(d)...); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.EqualFunc(got, want, func(a, b Document) bool {
		return a.ID == b.ID && bytes.Equal(a.Raw, b.Raw) && a.Withdrawn == b.Withdrawn && a.Modified.Equal(b.Modified) && bytes.Equal(a.Digest(), b.Digest())
	}) {
		t.Errorf("%+v", got)
	}
}

// Auditors can check a bundle without this program.
func TestOpenSSLAgrees(t *testing.T) {
	tool, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("no openssl")
	}
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	if out, err := exec.Command(tool, "genpkey", "-algorithm", "ed25519", "-out", path("key")).CombinedOutput(); err != nil {
		t.Skipf("openssl without Ed25519: %s", out)
	}
	text, _ := os.ReadFile(path("key"))
	key, err := ParsePrivate(text)
	if err != nil {
		t.Fatal(err)
	}
	public, _ := PublicPEM(key.Public().(ed25519.PublicKey))
	if again, err := ParsePublic(public); err != nil || Fingerprint(again) != Fingerprint(key.Public().(ed25519.PublicKey)) {
		t.Error(err)
	}
	message := []byte("manifest")
	for name, body := range map[string][]byte{"public": public, "message": message, "signature": ed25519.Sign(key, message)} {
		os.WriteFile(path(name), body, 0o600)
	}
	if out, err := exec.Command(tool, "pkeyutl", "-verify", "-pubin", "-inkey", path("public"), "-rawin", "-in", path("message"), "-sigfile", path("signature")).CombinedOutput(); err != nil {
		t.Errorf("%v %s", err, out)
	}
	if _, err = ParsePublic(text); err == nil {
		t.Error("a private key was accepted as a public one")
	}
}
