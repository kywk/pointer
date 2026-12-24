package platform_test

import (
	"bytes"
	"context"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"pointer/server/internal/platform"
	"pointer/server/internal/testdb"
)

// A healthy worker writes one line, however long it runs, and removes the
// heartbeats of workers that are long gone.
func TestHeartbeat(t *testing.T) {
	db := testdb.New(t)
	testdb.Exec(t, db, "INSERT INTO worker_heartbeat(version,last_run) VALUES('old',now()-interval '8 days'),('recent',now()-interval '6 days')")
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { platform.Work(ctx, db, "new"); close(done) }()
	for range 100 {
		if testdb.Value[int](t, db, "SELECT coalesce(max(runs),0)::int FROM worker_heartbeat WHERE version='new'") > 1 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	// The line would follow the second run at once.
	time.Sleep(200 * time.Millisecond)
	stop()
	<-done
	if n := strings.Count(out.String(), "heartbeat completed"); n != 1 {
		t.Errorf("%d lines in %s", n, out.String())
	}
	if got := testdb.Value[string](t, db, "SELECT string_agg(version||' '||(runs>1)||' '||(stopped_at IS NOT NULL),',' ORDER BY version) FROM worker_heartbeat"); got != "new true true,recent false false" {
		t.Error(got)
	}
}
