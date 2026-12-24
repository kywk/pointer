package notification

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/identity"
)

// Hold stops whatever waited in a restored copy. The copy cannot tell whether
// it was sent later. What nobody needs any more is skipped.
func Hold(ctx context.Context, tx pgx.Tx, recovery int64) (held, outdated int, err error) {
	if _, err = tx.Exec(ctx, "UPDATE delivery_attempt t SET finished_at=now(),result='unknown',error='interrupted' FROM delivery d WHERE d.id=t.delivery_id AND d.state='sending' AND t.finished_at IS NULL"); err != nil {
		return 0, 0, err
	}
	// The checks come first. Afterwards the same rows are changed once.
	err = tx.QueryRow(ctx, `WITH old AS MATERIALIZED (SELECT id,next_at,delivery_obstacle(id) AS reason FROM delivery WHERE state IN ('pending','sending') FOR UPDATE),
 d AS (UPDATE delivery d SET state=CASE WHEN reason IS NULL THEN 'held' ELSE 'skipped' END,version=version+1,held_due=old.next_at,next_at=NULL,lease_until=NULL,
   error=coalesce(reason,'restored'),finished_at=CASE WHEN reason IS NOT NULL THEN now() END FROM old WHERE d.id=old.id RETURNING d.state)
 SELECT count(*) FILTER (WHERE state='held'),count(*) FILTER (WHERE state='skipped') FROM d`).Scan(&held, &outdated)
	if err != nil {
		return 0, 0, err
	}
	_, err = publish(ctx, tx, message{kind: "recovery", occasion: fmt.Sprintf("recovery:%d", recovery), system: true, detail: map[string]any{"held": held}})
	return held, outdated, err
}

// Resume releases what was due only after the former service had stopped. No
// other evidence proves by itself that a message was never sent.
func Resume(ctx context.Context, tx pgx.Tx, stopped time.Time) (int, error) {
	tag, err := tx.Exec(ctx, "UPDATE delivery SET state='pending',version=version+1,next_at=greatest(held_due,now()),error=NULL WHERE state='held' AND held_due>$1", stopped)
	return int(tag.RowsAffected()), err
}

// RegisterRecovery adds the list that a person has to go through.
func RegisterRecovery(m *http.ServeMux, auth *identity.Server) {
	auth.Route(m, "GET", "recovery/deliveries", "system", 0, heldDeliveries)
	auth.Route(m, "POST", "recovery/deliveries/{id}/decisions", "system", 8<<10, decide)
}

func heldDeliveries(c *identity.Call) (any, error) {
	return c.Newest("SELECT id FROM delivery d WHERE CASE WHEN $1='decided' THEN EXISTS(SELECT FROM recovery_decision WHERE delivery_id=d.id) ELSE state='held' END",
		"SELECT "+deliveryItem+`||jsonb_build_object('dueAt',d.held_due,'obstacle',delivery_obstacle(d.id),
 'decision',(SELECT jsonb_build_object('decision',r.decision,'reason',r.reason,'evidence',r.evidence,'decidedBy',a.name,'decidedAt',r.decided_at)
  FROM recovery_decision r JOIN account a ON a.id=r.decided_by WHERE r.delivery_id=d.id ORDER BY r.id DESC LIMIT 1))`+
			deliveryTables+"WHERE d.id=batch.id", c.Req.URL.Query().Get("state"))
}

// decide settles one held delivery. The reason and the evidence stay on record.
func decide(c *identity.Call) (any, error) {
	var in struct {
		Version                    int64
		Decision, Reason, Evidence string
	}
	if err := c.Read(&in); err != nil {
		return nil, err
	}
	in.Reason, in.Evidence = strings.TrimSpace(in.Reason), strings.TrimSpace(in.Evidence)
	for _, text := range []string{in.Reason, in.Evidence} {
		if text == "" || utf8.RuneCountInString(text) > 1000 || strings.ContainsRune(text, 0) {
			return nil, identity.Invalid
		}
	}
	if in.Decision != "resend" && in.Decision != "skip" {
		return nil, identity.Invalid
	}
	var version int64
	var state string
	if err := c.Row("SELECT version,state FROM delivery WHERE id=$1 FOR UPDATE", c.ID()).Scan(&version, &state); err != nil {
		return nil, err
	}
	if version != in.Version || state != "held" {
		return nil, identity.Conflict
	}
	// The sender checks once more whether the message still has a reader.
	update := "UPDATE delivery SET state='pending',version=version+1,tries=0,next_at=now(),started_by=$2,error=NULL WHERE id=$1"
	if in.Decision == "skip" {
		update = "UPDATE delivery SET state='skipped',version=version+1,started_by=$2,error='recovery_skipped',finished_at=now() WHERE id=$1"
	}
	if _, err := c.Tx.Exec(c, update, c.ID(), c.AccountID); err != nil {
		return nil, err
	}
	if _, err := c.Tx.Exec(c, "INSERT INTO recovery_decision(delivery_id,decision,reason,evidence,decided_by) VALUES($1,$2,$3,$4,$5)", c.ID(), in.Decision, in.Reason, in.Evidence, c.AccountID); err != nil {
		return nil, err
	}
	return c.Changed("recovery."+in.Decision, c.ID())
}
