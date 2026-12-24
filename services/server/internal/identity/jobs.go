package identity

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"
)

// Accepted answers 202 with the location where the job can be polled.
func (c *Call) Accepted(jobID int64, body map[string]any) (any, error) {
	c.Status = http.StatusAccepted
	c.location = fmt.Sprintf("/api/v1/jobs/%d", jobID)
	body["jobId"] = jobID
	return body, nil
}

// Once replays the stored answer when the same caller repeats a request with
// the same Idempotency-Key and content. A concurrent duplicate waits here for
// the first transaction. Different content under a used key is a conflict.
func (c *Call) Once(operation string, content []byte, fn func() (int64, map[string]any, error)) (any, error) {
	key := c.Req.Header.Get("Idempotency-Key")
	if len(key) < 8 || len(key) > 200 {
		return nil, Problem{422, "idempotency_key", "請提供 8 至 200 字元的 Idempotency-Key。"}
	}
	target, digest := c.Req.PathValue("id"), sha256.Sum256(content)
	tag, err := c.Tx.Exec(c, `INSERT INTO idempotency(actor,operation,target,key,digest) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT DO NOTHING`, c.actor, operation, target, key, digest[:])
	if err != nil {
		return nil, err
	}
	var jobID int64
	var body map[string]any
	if tag.RowsAffected() == 0 {
		var stored []byte
		err = c.Row(`SELECT digest,job_id,answer FROM idempotency
 WHERE actor=$1 AND operation=$2 AND target=$3 AND key=$4`, c.actor, operation, target, key).Scan(&stored, &jobID, &body)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(stored, digest[:]) {
			return nil, Problem{409, "idempotency_conflict", "相同的 Idempotency-Key 已用於不同內容。"}
		}
		return c.Accepted(jobID, body)
	}
	if jobID, body, err = fn(); err != nil {
		return nil, err
	}
	if _, err = c.Tx.Exec(c, `UPDATE idempotency SET job_id=$5,answer=$6
 WHERE actor=$1 AND operation=$2 AND target=$3 AND key=$4`, c.actor, operation, target, key, jobID, body); err != nil {
		return nil, err
	}
	return c.Accepted(jobID, body)
}

// A service job follows service visibility. Source jobs hold no company data.
// Neither do bundles of public intelligence. Company-wide matching reveals hit counts, so only security admins see it.
func job(c *Call) (any, error) {
	var data json.RawMessage
	err := c.Row(`SELECT jsonb_build_object('id',id,'kind',kind,'state',state,'sourceId',source_id,'serviceId',service_id,
 'attempts',attempts,'createdAt',created_at,'startedAt',started_at,'finishedAt',finished_at,'result',result,'errorCode',error_code)
 FROM job WHERE id=$1 AND CASE
  WHEN service_id IS NOT NULL THEN service_id IN (SELECT id FROM visible_services($2))
  WHEN source_id IS NOT NULL OR kind IN ('bundle.import','retention.clean') THEN $3 ELSE $4 END`,
		c.ID(), c.AccountID, len(c.roles) > 0, c.Has("security_admin")).Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, Missing
	}
	return data, err
}
