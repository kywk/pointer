package intelligence

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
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
