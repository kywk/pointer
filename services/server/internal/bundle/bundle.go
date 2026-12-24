// Package bundle defines the signed file that carries public intelligence into
// an isolated network. It holds documents as their sources published them. Both
// sides read them with the same rules, so the way they came makes no difference.
package bundle

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"time"
	"unicode/utf8"

	"pointer/server/internal/platform"
)

// Format changes when an older reader could misunderstand a newer file.
const Format = "pointer-bundle/1"

const (
	manifestFile  = "manifest.json"
	signatureFile = "manifest.sig"
	manifestLimit = 1 << 20
	lineLimit     = 32 << 20
)

// Reasons to refuse a file. None of them can be cured by trying again.
var (
	ErrFormat    = platform.Failure{Code: "bundle_format", Permanent: true}
	ErrVersion   = platform.Failure{Code: "bundle_unsupported", Permanent: true}
	ErrSigner    = platform.Failure{Code: "untrusted_signer", Permanent: true}
	ErrSignature = platform.Failure{Code: "invalid_signature", Permanent: true}
	ErrDamaged   = platform.Failure{Code: "bundle_damaged", Permanent: true}
)

// Manifest says what a bundle contains. The signature covers its exact bytes,
// and it names the digest of every other file.
type Manifest struct {
	Format string `json:"format"`
	ID     string `json:"id"`
	// Series names the collection on the connected host. Its versions count up.
	Series  string `json:"series"`
	Version int64  `json:"version"`
	// Base is the version that an incremental bundle continues, or 0.
	Base      int64     `json:"base"`
	CreatedAt time.Time `json:"createdAt"`
	Signer    string    `json:"signer"`
	Sources   []Source  `json:"sources"`
}

// Source describes one public source and the file with its documents.
type Source struct {
	Name          string   `json:"name"`
	Kind          string   `json:"kind"`
	URL           string   `json:"url"`
	RedirectHosts []string `json:"redirectHosts,omitempty"`
	// Position lets a site that goes online later continue from here.
	Position    json.RawMessage `json:"position"`
	CoveredFrom time.Time       `json:"coveredFrom,omitzero"`
	CoveredTo   time.Time       `json:"coveredTo,omitzero"`
	// CollectedAt is the last time that the source was read completely.
	CollectedAt time.Time `json:"collectedAt"`
	File        string    `json:"file"`
	Documents   int       `json:"documents"`
	Size        int64     `json:"size"`
	SHA256      string    `json:"sha256"`
}

// Document is one record in the form its source published it.
type Document struct {
	ID        string
	Modified  time.Time
	Withdrawn bool
	Raw       []byte
}

// line keeps the published bytes exactly, since their digest tells revisions
// apart. Text stays readable. Anything else is encoded.
type line struct {
	ID        string    `json:"id"`
	Modified  time.Time `json:"modified,omitzero"`
	Withdrawn bool      `json:"withdrawn,omitempty"`
	Text      string    `json:"text,omitempty"`
	Bytes     []byte    `json:"bytes,omitempty"`
}

func (d Document) Digest() []byte {
	sum := sha256.Sum256(d.Raw)
	if d.Withdrawn {
		sum = sha256.Sum256(append(sum[:], "withdrawn"...))
	}
	return sum[:]
}

// Replaces tells whether the document is a new revision of the one known by
// its digest and time. A repeated or older one changes nothing.
func (d Document) Replaces(digest []byte, modified *time.Time) bool {
	return !bytes.Equal(d.Digest(), digest) && (modified == nil || !d.Modified.Before(*modified))
}

// Writer builds a bundle. The manifest comes last, once all digests are known.
type Writer struct {
	zip      *zip.Writer
	manifest Manifest
	digest   hash.Hash
	out      *bufio.Writer
	encoder  *json.Encoder
}

type counter struct {
	io.Writer
	n *int64
}

func (c counter) Write(p []byte) (int, error) {
	n, err := c.Writer.Write(p)
	*c.n += int64(n)
	return n, err
}

func NewWriter(out io.Writer, m Manifest) *Writer {
	m.Format, m.Sources = Format, nil
	return &Writer{zip: zip.NewWriter(out), manifest: m}
}

// Source starts the file of the next source.
func (w *Writer) Source(s Source) error {
	if err := w.finish(); err != nil {
		return err
	}
	s.File = fmt.Sprintf("%02d-%s.jsonl", len(w.manifest.Sources)+1, s.Kind)
	s.Documents, s.Size = 0, 0
	file, err := w.zip.CreateHeader(&zip.FileHeader{Name: s.File, Method: zip.Deflate, Modified: w.manifest.CreatedAt})
	if err != nil {
		return err
	}
	w.manifest.Sources = append(w.manifest.Sources, s)
	w.digest = sha256.New()
	w.out = bufio.NewWriterSize(counter{io.MultiWriter(file, w.digest), &w.manifest.Sources[len(w.manifest.Sources)-1].Size}, 1<<16)
	w.encoder = json.NewEncoder(w.out)
	w.encoder.SetEscapeHTML(false)
	return nil
}

func (w *Writer) Add(d Document) error {
	l := line{ID: d.ID, Modified: d.Modified, Withdrawn: d.Withdrawn}
	if utf8.Valid(d.Raw) {
		l.Text = string(d.Raw)
	} else {
		l.Bytes = d.Raw
	}
	w.manifest.Sources[len(w.manifest.Sources)-1].Documents++
	return w.encoder.Encode(l)
}

func (w *Writer) finish() error {
	if w.out == nil {
		return nil
	}
	err := w.out.Flush()
	w.manifest.Sources[len(w.manifest.Sources)-1].SHA256 = hex.EncodeToString(w.digest.Sum(nil))
	w.out = nil
	return err
}

// Close signs the manifest and completes the file.
func (w *Writer) Close(key ed25519.PrivateKey) (Manifest, error) {
	if err := w.finish(); err != nil {
		return w.manifest, err
	}
	w.manifest.Signer = Fingerprint(key.Public().(ed25519.PublicKey))
	body, err := json.MarshalIndent(w.manifest, "", "  ")
	if err != nil {
		return w.manifest, err
	}
	for _, f := range []struct {
		name string
		body []byte
	}{{manifestFile, body}, {signatureFile, ed25519.Sign(key, body)}} {
		file, err := w.zip.CreateHeader(&zip.FileHeader{Name: f.name, Method: zip.Store, Modified: w.manifest.CreatedAt})
		if err == nil {
			_, err = file.Write(f.body)
		}
		if err != nil {
			return w.manifest, err
		}
	}
	return w.manifest, w.zip.Close()
}

// Reader gives access to a bundle whose manifest a trusted signer signed.
type Reader struct {
	Manifest Manifest
	// Digest identifies the manifest, and through it the whole content.
	Digest []byte
	files  map[string]*zip.File
}

// Open checks the signature before it believes anything else. Trusted returns
// the public key for a fingerprint, or ErrSigner.
func Open(file io.ReaderAt, size int64, trusted func(fingerprint string) (ed25519.PublicKey, error)) (*Reader, error) {
	archive, err := zip.NewReader(file, size)
	if err != nil {
		return nil, ErrFormat
	}
	r := &Reader{files: map[string]*zip.File{}}
	for _, f := range archive.File {
		if r.files[f.Name] != nil {
			return nil, ErrFormat
		}
		r.files[f.Name] = f
	}
	body, err := r.small(manifestFile, manifestLimit)
	if err != nil {
		return nil, err
	}
	signature, err := r.small(signatureFile, ed25519.SignatureSize)
	if err != nil {
		return nil, err
	}
	var claim struct{ Format, Signer string }
	if json.Unmarshal(body, &claim) != nil || claim.Format == "" {
		return nil, ErrFormat
	}
	key, err := trusted(claim.Signer)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(key, body, signature) {
		return nil, ErrSignature
	}
	if claim.Format != Format {
		return nil, ErrVersion
	}
	if json.Unmarshal(body, &r.Manifest) != nil {
		return nil, ErrFormat
	}
	m := r.Manifest
	if m.ID == "" || m.Series == "" || m.Version < 1 || m.Base < 0 || m.Base >= m.Version || m.CreatedAt.IsZero() ||
		len(m.Sources) == 0 || len(r.files) != len(m.Sources)+2 {
		return nil, ErrFormat
	}
	sum := sha256.Sum256(body)
	r.Digest = sum[:]
	return r, nil
}

func (r *Reader) small(name string, limit int64) ([]byte, error) {
	f := r.files[name]
	if f == nil {
		return nil, ErrFormat
	}
	in, err := f.Open()
	if err != nil {
		return nil, ErrFormat
	}
	defer in.Close()
	body, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil || int64(len(body)) > limit {
		return nil, ErrFormat
	}
	return body, nil
}

// Verify compares every file with the manifest before anything is used.
func (r *Reader) Verify(ctx context.Context) error {
	for _, s := range r.Manifest.Sources {
		f := r.files[s.File]
		if f == nil {
			return ErrDamaged
		}
		in, err := f.Open()
		if err != nil {
			return ErrDamaged
		}
		sum := sha256.New()
		// One byte more than promised is enough to notice a longer file.
		n, err := io.Copy(sum, io.LimitReader(in, s.Size+1))
		in.Close()
		if err != nil || n != s.Size || hex.EncodeToString(sum.Sum(nil)) != s.SHA256 {
			return ErrDamaged
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return nil
}

// Each hands over the documents of one source in batches.
func (r *Reader) Each(s Source, batch int, fn func([]Document) error) error {
	f := r.files[s.File]
	if f == nil {
		return ErrDamaged
	}
	in, err := f.Open()
	if err != nil {
		return ErrDamaged
	}
	defer in.Close()
	lines := bufio.NewScanner(in)
	lines.Buffer(make([]byte, 1<<16), lineLimit)
	documents, count := make([]Document, 0, batch), 0
	for lines.Scan() {
		var l line
		if json.Unmarshal(lines.Bytes(), &l) != nil || l.ID == "" {
			return ErrFormat
		}
		d := Document{ID: l.ID, Modified: l.Modified, Withdrawn: l.Withdrawn, Raw: l.Bytes}
		if l.Bytes == nil {
			d.Raw = []byte(l.Text)
		}
		documents = append(documents, d)
		if count++; len(documents) == batch {
			if err := fn(documents); err != nil {
				return err
			}
			documents = documents[:0]
		}
	}
	if lines.Err() != nil || count != s.Documents {
		return ErrFormat
	}
	if len(documents) == 0 {
		return nil
	}
	return fn(documents)
}
