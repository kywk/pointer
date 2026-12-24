package intelligence

import (
	"encoding/json"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pointer/server/internal/bundle"
	"pointer/server/internal/testdb"
)

// Site lets tests outside of this package serve files to a collector.
type Site struct{ *site }

func (s Site) Set(path, body string) { s.set(path, body) }
func (s Site) Address() string       { return s.url() }

func Setup(t *testing.T) (*Collector, Site) {
	c, s := setup(t)
	return c, Site{s}
}
func (c *Collector) Database() *pgxpool.Pool                  { return c.db }
func (c *Collector) Add(t *testing.T, kind, url string) int64 { return c.add(t, kind, url) }
func (c *Collector) SyncOnce(t *testing.T, id int64) string   { return c.sync(t, id) }
func OSVRecord(id, modified, vector, aliases string) string {
	return osvRecord(id, modified, vector, aliases)
}
func ArchiveOf(t *testing.T, files ...string) string { return archiveOf(t, files...) }

const High, Critical = high, critical

// Receive reads and stores one original the way a download of the source does.
func Receive(t *testing.T, db *pgxpool.Pool, kind, raw string) {
	t.Helper()
	var name struct {
		ID          string
		CVEMetadata struct{ CVEID string }
	}
	if err := json.Unmarshal([]byte(raw), &name); err != nil {
		t.Fatal(err)
	}
	r, err := restore(kind, bundle.Document{ID: name.ID + name.CVEMetadata.CVEID, Raw: []byte(raw)})
	if err != nil {
		t.Fatal(err)
	}
	source := testdb.Value[int64](t, db, `INSERT INTO source(name,kind,url,trust,interval_minutes) VALUES($1,$1,'https://'||$1||'.example','A',60)
 ON CONFLICT (name) DO UPDATE SET url=excluded.url RETURNING id`, kind)
	job := testdb.Value[int64](t, db, "INSERT INTO job(kind,source_id,state) VALUES('source.sync',$1,'succeeded') RETURNING id", source)
	if err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		_, err := store(t.Context(), tx, job, source, []record{r})
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
