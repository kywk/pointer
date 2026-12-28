// Package mirror keeps public intelligence on a connected host and turns it
// into bundles. It knows nothing about the company and needs no database.
package mirror

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
	"pointer/server/internal/bundle"
	"pointer/server/internal/intelligence"
	"pointer/server/internal/platform"
)

// Defaults lists the public sources that a new installation of the server
// knows, without the one that refuses programs.
//
//go:embed sources.json
var Defaults []byte

// Store is the collection on disk. Every document carries the version of the
// first bundle that contained its present revision.
type Store struct {
	db     *bolt.DB
	series string
	// version counts the bundles that were completed.
	version int64
}

var meta, state, documents = []byte("meta"), []byte("state"), []byte("documents")

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	db, err := bolt.Open(filepath.Join(dir, "collection.db"), 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if errors.Is(err, bolt.ErrTimeout) {
		return nil, errors.New("another process uses this state directory")
	}
	if err != nil {
		return nil, err
	}
	s := &Store{db: db}
	err = db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(meta)
		if err != nil {
			return err
		}
		if b.Get([]byte("series")) == nil {
			if err = b.Put([]byte("series"), []byte(rand.Text())); err != nil {
				return err
			}
		}
		s.series = string(b.Get([]byte("series")))
		if v := b.Get([]byte("version")); v != nil {
			s.version = int64(binary.BigEndian.Uint64(v))
		}
		return nil
	})
	if err != nil {
		db.Close()
	}
	return s, err
}

func (s *Store) Close() error { return s.db.Close() }

// Version is the last completed bundle, or 0.
func (s *Store) Version() int64 { return s.version }

// progress is what the collection knows about one source.
type progress struct {
	Position    json.RawMessage `json:"position"`
	CoveredFrom time.Time       `json:"coveredFrom,omitzero"`
	CoveredTo   time.Time       `json:"coveredTo,omitzero"`
	CollectedAt time.Time       `json:"collectedAt,omitzero"`
}

// entry is a stored document behind the version that brought it.
type entry struct {
	Modified  *time.Time `json:"m,omitempty"`
	Withdrawn bool       `json:"w,omitempty"`
	Digest    []byte     `json:"d"`
}

// A stored document is its version, the length of its header, the header and
// the compressed original.
func pack(version int64, d bundle.Document) ([]byte, error) {
	e := entry{Withdrawn: d.Withdrawn, Digest: d.Digest()}
	if !d.Modified.IsZero() {
		e.Modified = &d.Modified
	}
	head, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.Write(binary.BigEndian.AppendUint64(nil, uint64(version)))
	out.Write(binary.BigEndian.AppendUint16(nil, uint16(len(head))))
	out.Write(head)
	w, err := flate.NewWriter(&out, flate.BestSpeed)
	if err != nil {
		return nil, err
	}
	w.Write(d.Raw)
	err = w.Close()
	return out.Bytes(), err
}

func header(value []byte) (version int64, e entry, rest []byte, err error) {
	if len(value) < 10 {
		return 0, e, nil, errors.New("damaged collection")
	}
	end := 10 + int(binary.BigEndian.Uint16(value[8:]))
	if len(value) < end {
		return 0, e, nil, errors.New("damaged collection")
	}
	err = json.Unmarshal(value[10:end], &e)
	return int64(binary.BigEndian.Uint64(value)), e, value[end:], err
}

const maxUnpackedDocumentBytes = 32 << 20 // 32 MiB safety cap against decompression bombs

func unpack(id, value []byte) (d bundle.Document, err error) {
	_, e, rest, err := header(value)
	if err != nil {
		return d, err
	}
	d = bundle.Document{ID: string(id), Withdrawn: e.Withdrawn}
	if e.Modified != nil {
		d.Modified = *e.Modified
	}
	r := flate.NewReader(bytes.NewReader(rest))
	defer r.Close()
	d.Raw, err = io.ReadAll(io.LimitReader(r, maxUnpackedDocumentBytes+1))
	if err != nil {
		return d, err
	}
	if len(d.Raw) > maxUnpackedDocumentBytes {
		return d, errors.New("document exceeds size limit")
	}
	return d, nil
}

// shelf is one source inside the store.
type shelf struct {
	*Store
	name []byte
}

func (s *Store) shelf(source bundle.Source) shelf {
	return shelf{s, []byte(source.Kind + " " + source.URL)}
}

func (s shelf) progress() (p progress, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(s.name)
		if b == nil {
			return nil
		}
		return json.Unmarshal(b.Get(state), &p)
	})
	return p, err
}

func (s shelf) Save(_ context.Context, batch []bundle.Document, position json.RawMessage, from, to time.Time) (added, revised, unchanged int, err error) {
	// Compressing outside of the transaction lets other sources go on.
	packed := make([][]byte, len(batch))
	for i, d := range batch {
		if packed[i], err = pack(s.version+1, d); err != nil {
			return 0, 0, 0, err
		}
	}
	err = s.db.Batch(func(tx *bolt.Tx) error {
		// A batch can run again, so it counts from the beginning.
		added, revised, unchanged = 0, 0, 0
		b, err := tx.CreateBucketIfNotExists(s.name)
		if err != nil {
			return err
		}
		docs, err := b.CreateBucketIfNotExists(documents)
		if err != nil {
			return err
		}
		for i, d := range batch {
			old := docs.Get([]byte(d.ID))
			if old != nil {
				_, e, _, err := header(old)
				if err != nil {
					return err
				}
				if !d.Replaces(e.Digest, e.Modified) {
					unchanged++
					continue
				}
				revised++
			} else {
				added++
			}
			if err := docs.Put([]byte(d.ID), packed[i]); err != nil {
				return err
			}
		}
		var p progress
		if value := b.Get(state); value != nil {
			if err := json.Unmarshal(value, &p); err != nil {
				return err
			}
		}
		p.Position = position
		if !from.IsZero() && (p.CoveredFrom.IsZero() || from.Before(p.CoveredFrom)) {
			p.CoveredFrom = from.UTC()
		}
		if to.After(p.CoveredTo) {
			p.CoveredTo = to.UTC()
		}
		value, err := json.Marshal(p)
		if err != nil {
			return err
		}
		return b.Put(state, value)
	})
	return added, revised, unchanged, err
}

func (s shelf) Listed(context.Context) (listed []bundle.Document, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(s.name)
		if b == nil {
			return nil
		}
		return b.Bucket(documents).ForEach(func(id, value []byte) error {
			d, err := unpack(id, value)
			if err == nil && !d.Withdrawn {
				listed = append(listed, d)
			}
			return err
		})
	})
	return listed, err
}

func (s shelf) collected(at time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(s.name)
		if b == nil {
			return errors.New("the source stored nothing")
		}
		var p progress
		if err := json.Unmarshal(b.Get(state), &p); err != nil {
			return err
		}
		p.CollectedAt = at.UTC().Truncate(time.Second)
		value, err := json.Marshal(p)
		if err != nil {
			return err
		}
		return b.Put(state, value)
	})
}

// Request says which bundle to make.
type Request struct {
	Sources []bundle.Source
	// Base is the version that the other side has, or 0 for everything.
	Base int64
	// AllowStale keeps going when a source cannot be read. Its earlier
	// documents and dates are used, and a source without any is left out.
	AllowStale bool
	// Pauses before another try at a source that failed for the moment. Each
	// try goes on where the last one stopped, and progress starts the count again.
	Pauses []time.Duration
	Key    ed25519.PrivateKey
	Out    string
	Log    func(format string, args ...any)
}

// Create reads all sources and writes what the other side lacks.
func (s *Store) Create(ctx context.Context, c *intelligence.Collector, q Request) (m bundle.Manifest, err error) {
	if q.Base < 0 || q.Base > s.version {
		return m, fmt.Errorf("version %d does not exist yet, the last one is %d", q.Base, s.version)
	}
	if err = s.collect(ctx, c, q); err != nil {
		return m, err
	}
	// The file appears under its name only when it is complete.
	out, err := os.OpenFile(q.Out+".partial", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return m, err
	}
	defer os.Remove(out.Name())
	defer out.Close()
	w := bundle.NewWriter(out, bundle.Manifest{ID: rand.Text(), Series: s.series, Version: s.version + 1, Base: q.Base, CreatedAt: time.Now().UTC().Truncate(time.Second)})
	sources := 0
	for _, source := range q.Sources {
		shelf := s.shelf(source)
		p, err := shelf.progress()
		if err != nil {
			return m, err
		}
		if p.CollectedAt.IsZero() {
			continue
		}
		sources++
		source.Position, source.CoveredFrom, source.CoveredTo, source.CollectedAt = p.Position, p.CoveredFrom, p.CoveredTo, p.CollectedAt
		if err = w.Source(source); err != nil {
			return m, err
		}
		err = s.db.View(func(tx *bolt.Tx) error {
			return tx.Bucket(shelf.name).Bucket(documents).ForEach(func(id, value []byte) error {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if int64(binary.BigEndian.Uint64(value)) <= q.Base {
					return nil
				}
				d, err := unpack(id, value)
				if err != nil {
					return err
				}
				return w.Add(d)
			})
		})
		if err != nil {
			return m, err
		}
	}
	if sources == 0 {
		return m, errors.New("no source could be read")
	}
	if m, err = w.Close(q.Key); err != nil {
		return m, err
	}
	if err = out.Sync(); err != nil {
		return m, err
	}
	// The version counts first. A lost file leaves a gap, but no version ever
	// stands for two different contents.
	if err = s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(meta).Put([]byte("version"), binary.BigEndian.AppendUint64(nil, uint64(m.Version)))
	}); err != nil {
		return m, err
	}
	s.version = m.Version
	return m, os.Rename(out.Name(), q.Out)
}

// read brings one source up to date.
func (s *Store) read(ctx context.Context, c *intelligence.Collector, q Request, source bundle.Source) error {
	shelf := s.shelf(source)
	p, err := shelf.progress()
	if err != nil {
		return err
	}
	source.Position = p.Position
	began := time.Now()
	n, err := c.Collect(ctx, source, shelf)
	if err != nil {
		return err
	}
	q.Log("%s: %d new, %d revised, %d unchanged, %d rejected", source.Name, n.Added, n.Revised, n.Unchanged, len(n.Rejected))
	return shelf.collected(began)
}

// collect reads the sources side by side, as each one has its own site.
func (s *Store) collect(ctx context.Context, c *intelligence.Collector, q Request) error {
	failures := make([]error, len(q.Sources))
	var wg sync.WaitGroup
	for i, source := range q.Sources {
		wg.Go(func() {
			for try := 0; ; try++ {
				before, _ := s.shelf(source).progress()
				err := s.read(ctx, c, q, source)
				failures[i] = err
				var failure platform.Failure
				if err == nil {
					return
				} else if !errors.As(err, &failure) {
					q.Log("%s: failed", source.Name)
					return
				}
				q.Log("%s: failed with %s", source.Name, failure.Code)
				// A long first load may stumble often and still arrive.
				if after, _ := s.shelf(source).progress(); !bytes.Equal(before.Position, after.Position) {
					try = 0
				}
				if failure.Permanent || try == len(q.Pauses) {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(q.Pauses[try]):
				}
			}
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := errors.Join(failures...); err != nil && !q.AllowStale {
		return errors.New("not every source could be read. What arrived is kept for the next attempt. Repeat the command, or add --allow-stale to use the earlier data of the failed sources")
	}
	return nil
}
