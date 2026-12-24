package intelligence

import (
	"context"
	"encoding/json"
	"time"

	"pointer/server/internal/bundle"
)

// Mirror is a collection of public documents outside of the database. It keeps
// every document with the position that the documents complete.
type Mirror interface {
	Save(ctx context.Context, documents []bundle.Document, position json.RawMessage, from, to time.Time) (added, revised, unchanged int, err error)
	// Listed returns the documents that are not withdrawn.
	Listed(ctx context.Context) ([]bundle.Document, error)
}

// Outcome counts what one collection brought. Rejected names the documents
// that could not be read.
type Outcome struct {
	Added, Revised, Unchanged int
	Rejected                  []string
}

// Collect reads a source into a mirror with the rules of the server. It goes
// on until the first load is complete.
func (c *Collector) Collect(ctx context.Context, s bundle.Source, m Mirror) (Outcome, error) {
	r := &run{Collector: c, sink: mirrored{m}, source: source{Kind: s.Kind, URL: s.URL, RedirectHosts: s.RedirectHosts}}
	if len(s.Position) > 0 {
		if err := json.Unmarshal(s.Position, &r.source.Position); err != nil {
			return Outcome{}, err
		}
	}
	var err error
	for first := true; err == nil && (first || r.again); first = false {
		r.again = false
		err = r.read(ctx)
	}
	if err == nil && r.source.Position.Gap != nil {
		err = errGap
	}
	return Outcome{r.tally.Added, r.tally.Revised, r.tally.Unchanged, r.rejected}, err
}

type mirrored struct{ Mirror }

func (m mirrored) save(ctx context.Context, r *run, records []record, next position) (n tally, err error) {
	documents := make([]bundle.Document, len(records))
	for i, each := range records {
		documents[i] = each.document()
	}
	at, err := json.Marshal(next)
	if err != nil {
		return n, err
	}
	n.Added, n.Revised, n.Unchanged, err = m.Save(ctx, documents, at, r.from, r.reached(next))
	return n, err
}

func (m mirrored) listed(ctx context.Context, r *run) ([]record, error) {
	documents, err := m.Listed(ctx)
	if err != nil {
		return nil, err
	}
	records := make([]record, len(documents))
	for i, d := range documents {
		if records[i], err = restore(r.source.Kind, d); err != nil {
			return nil, err
		}
	}
	return records, nil
}

// restore reads a published document again with the rules for its source.
func restore(kind string, d bundle.Document) (r record, err error) {
	switch kind {
	case "cve":
		r, err = parseCVE(d.Raw)
	case "nvd":
		r, err = parseNVD(d.Raw)
	case "osv":
		r, err = parseOSV(d.Raw)
	case "kev":
		// An entry does not say itself when it was changed or withdrawn.
		r, err = parseKEV(d.Raw)
		r.Modified, r.Withdrawn = d.Modified, d.Withdrawn
	case "feed":
		var e feedItem
		if json.Unmarshal(d.Raw, &e) != nil {
			return r, errFormat
		}
		var ok bool
		if r, _, ok = article(e); !ok {
			return r, errFormat
		}
	default:
		return r, errFormat
	}
	if err == nil && (r.ID != d.ID || r.Withdrawn != d.Withdrawn) {
		err = errFormat
	}
	r.Raw = d.Raw
	return r, err
}
