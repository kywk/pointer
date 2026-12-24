package recovery

import (
	"encoding/json"
	"net/http"

	"pointer/server/internal/identity"
)

func Register(m *http.ServeMux, auth *identity.Server) {
	auth.Route(m, "GET", "recovery", "system", 0, state)
	auth.Route(m, "GET", "recovery/backups", "system", 0, backups)
}

const backupItem = `jsonb_build_object('id',b.id,'file',b.file,'state',b.state,'startedAt',b.started_at,'finishedAt',b.finished_at,'size',b.size,'digest',b.digest)`

func state(c *identity.Call) (any, error) {
	var out json.RawMessage
	err := c.Row(`SELECT jsonb_build_object('backup',(SELECT ` + backupItem + ` FROM backup_run b WHERE state='succeeded' ORDER BY id DESC LIMIT 1),
 'overdue',NOT EXISTS(SELECT FROM backup_run WHERE state='succeeded' AND started_at>now()-interval '26 hours'),
 'recovery',(SELECT jsonb_build_object('dataAt',data_at,'stoppedAt',stopped_at,'startedAt',started_at,'resumed',resumed,'outdated',outdated) FROM recovery ORDER BY id DESC LIMIT 1),
 'held',(SELECT count(*) FROM delivery WHERE state='held'))`).Scan(&out)
	return out, err
}

func backups(c *identity.Call) (any, error) {
	return c.Newest("SELECT id FROM backup_run", "SELECT "+backupItem+" FROM backup_run b WHERE b.id=batch.id")
}
