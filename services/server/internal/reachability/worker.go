package reachability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/identity"
	"pointer/server/internal/inventory"
	"pointer/server/internal/platform"
)

const (
	maxDispatchAttempts = 3
	answerLimit         = 2 << 20
)

// Schedule runs the asynchronous analysis job dispatcher and timeout reaper loops.
func (s *Service) Schedule(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() {
		for ctx.Err() == nil {
			didWork := false
			if platform.Ready(ctx, s.db) {
				var err error
				didWork, err = s.DispatchOnce(ctx)
				if err != nil && ctx.Err() == nil {
					log.Print("reachability dispatch unavailable")
				}
			}
			if didWork {
				continue
			}
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
		}
	})
	wg.Go(func() {
		for ctx.Err() == nil {
			if platform.Ready(ctx, s.db) {
				if _, err := s.ReapTimeouts(ctx); err != nil && ctx.Err() == nil {
					log.Print("reachability timeout reaper unavailable")
				}
			}
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
			}
		}
	})
	wg.Wait()
}

type dispatchTask struct {
	jobID, cuID   int64
	messageID     string
	attempts      int
	mode          string
	endpoint      string
	project       string
	agent         string
	secret        string
	payload       map[string]any
}

// DispatchOnce claims at most one queued analysis_job, sends it to the configured
// Controlled Analysis Agent outside any database transaction, and transitions
// the job state safely.
func (s *Service) DispatchOnce(ctx context.Context) (bool, error) {
	var candidateJobID, candidateCuID int64
	err := s.db.QueryRow(ctx, `SELECT id,code_usage_id FROM analysis_job
 WHERE status='queued' AND next_run_at<=now() ORDER BY next_run_at,id LIMIT 1`).Scan(&candidateJobID, &candidateCuID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	var task *dispatchTask
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// Global lock order: code_usage_assessment BEFORE analysis_job.
		var cu struct {
			assessmentID, vulnID int64
			componentID          *int64
			surfaceID            *int64
			supersededAt         *time.Time
			vulnKey              string
			pkgKey, name         string
			version, purl        string
			repoURL, commitSHA   string
			branch, provider     string
		}
		err := tx.QueryRow(ctx, `SELECT cu.assessment_id,cu.vulnerability_id,a.component_id,cu.surface_id,cu.superseded_at,
 v.key,coalesce(c.package_key,cu.package_key),coalesce(c.name,''),coalesce(c.version,''),coalesce(c.purl,cu.purl),
 coalesce(b.repo_url,''),coalesce(b.commit_sha,''),coalesce(b.branch,''),coalesce(b.source_provider,'')
 FROM code_usage_assessment cu
 JOIN assessment a ON a.id=cu.assessment_id
 JOIN vulnerability v ON v.id=cu.vulnerability_id
 JOIN build b ON b.id=cu.build_id
 LEFT JOIN component_occurrence c ON c.id=a.component_id
 WHERE cu.id=$1 FOR UPDATE OF cu`, candidateCuID).
			Scan(&cu.assessmentID, &cu.vulnID, &cu.componentID, &cu.surfaceID, &cu.supersededAt,
				&cu.vulnKey, &cu.pkgKey, &cu.name, &cu.version, &cu.purl,
				&cu.repoURL, &cu.commitSHA, &cu.branch, &cu.provider)
		if err != nil {
			return err
		}

		var messageID string
		var attempts int
		err = tx.QueryRow(ctx, `SELECT message_id::text,attempts FROM analysis_job
 WHERE id=$1 AND status='queued' AND next_run_at<=now() FOR UPDATE SKIP LOCKED`, candidateJobID).
			Scan(&messageID, &attempts)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if cu.supersededAt != nil {
			_, err = tx.Exec(ctx, `UPDATE analysis_job SET status='cancelled',finished_at=now(),last_error='assessment_superseded'
 WHERE id=$1 AND status='queued'`, candidateJobID)
			return err
		}

		var mode, endpoint, project, agent string
		var credID *int64
		var timeoutSec int
		if err := tx.QueryRow(ctx, `SELECT mode,endpoint,project,agent,credential_id,timeout_seconds FROM reachability_setting`).
			Scan(&mode, &endpoint, &project, &agent, &credID, &timeoutSec); err != nil {
			return err
		}
		if mode == "off" {
			if _, err := tx.Exec(ctx, `UPDATE analysis_job SET status='failed',finished_at=now(),last_error='agent_not_configured'
 WHERE id=$1 AND status='queued'`, candidateJobID); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE code_usage_assessment SET verdict='undetermined',failure_reason='agent_not_configured',updated_at=now()
 WHERE id=$1 AND verdict='pending'`, candidateCuID)
			return err
		}

		var secret string
		if credID != nil {
			secret, err = s.auth.OpenIntegration(ctx, tx, *credID, "agent")
			if errors.Is(err, pgx.ErrNoRows) {
				if _, uErr := tx.Exec(ctx, `UPDATE analysis_job SET status='failed',finished_at=now(),last_error='credential'
 WHERE id=$1 AND status='queued'`, candidateJobID); uErr != nil {
					return uErr
				}
				_, uErr := tx.Exec(ctx, `UPDATE code_usage_assessment SET verdict='undetermined',failure_reason='agent_unavailable',updated_at=now()
 WHERE id=$1 AND verdict='pending'`, candidateCuID)
				return uErr
			}
			if err != nil {
				return err
			}
		}

		var paths any = []any{}
		if cu.componentID != nil {
			p, _, err := inventory.Paths(&identity.Call{Context: ctx}, tx, *cu.componentID)
			if err != nil {
				return err
			}
			paths = p
		}

		var surface any
		if cu.surfaceID != nil {
			var raw json.RawMessage
			err := tx.QueryRow(ctx, `SELECT jsonb_build_object(
 'id',id,'packageKey',package_key,'revision',revision,'status',status,'summary',summary,
 'affectedModules',affected_modules,'affectedSymbols',affected_symbols,'requiredConditions',required_conditions,
 'citations',citations,'provider',provider,'generator',generator,'confidence',confidence::float8,'generatedAt',generated_at)
 FROM vulnerable_surface WHERE id=$1`, *cu.surfaceID).Scan(&raw)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if err == nil {
				surface = raw
			}
		}

		attempts++
		if _, err := tx.Exec(ctx, `UPDATE analysis_job
 SET status='dispatched',attempts=$2,timeout_at=now()+$3*interval '1 second'
 WHERE id=$1 AND status='queued'`, candidateJobID, attempts, timeoutSec); err != nil {
			return err
		}

		task = &dispatchTask{
			jobID:     candidateJobID,
			cuID:      candidateCuID,
			messageID: messageID,
			attempts:  attempts,
			mode:      mode,
			endpoint:  endpoint,
			project:   project,
			agent:     agent,
			secret:    secret,
			payload: map[string]any{
				"analysisJobId": candidateJobID,
				"codeUsageId":   candidateCuID,
				"callbackUrl":   s.auth.Origin() + fmt.Sprintf("/api/v1/internal/analysis-jobs/%d/result", candidateJobID),
				"vulnerability": map[string]any{
					"id":  cu.vulnID,
					"key": cu.vulnKey,
				},
				"package": map[string]any{
					"key":     cu.pkgKey,
					"name":    cu.name,
					"version": cu.version,
					"purl":    cu.purl,
				},
				"source": map[string]any{
					"repoUrl":        cu.repoURL,
					"commitSha":      cu.commitSHA,
					"branch":         cu.branch,
					"sourceProvider": cu.provider,
				},
				"dependencyPaths":   paths,
				"vulnerableSurface": surface,
			},
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	if task == nil {
		return false, nil
	}

	extTaskID, dispatchErr := s.sendTask(ctx, task)
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// Global lock order: code_usage_assessment BEFORE analysis_job.
		if _, err := tx.Exec(ctx, "SELECT FROM code_usage_assessment WHERE id=$1 FOR UPDATE", task.cuID); err != nil {
			return err
		}
		var currentStatus string
		err := tx.QueryRow(ctx, "SELECT status FROM analysis_job WHERE id=$1 FOR UPDATE", task.jobID).Scan(&currentStatus)
		if errors.Is(err, pgx.ErrNoRows) || currentStatus != "dispatched" {
			return nil
		}
		if err != nil {
			return err
		}

		if dispatchErr == nil {
			_, err = tx.Exec(ctx, `UPDATE analysis_job
 SET status='running',external_task_id=coalesce(nullif($2,''),external_task_id),last_error=NULL
 WHERE id=$1 AND status='dispatched'`, task.jobID, extTaskID)
			return err
		}

		var failure platform.Failure
		if !errors.As(dispatchErr, &failure) {
			failure.Code = "network"
		}
		if !failure.Permanent && task.attempts < maxDispatchAttempts {
			backoff := failure.After
			if backoff <= 0 {
				backoff = time.Duration(1<<task.attempts) * 5 * time.Second
			}
			_, err = tx.Exec(ctx, `UPDATE analysis_job
 SET status='queued',next_run_at=now()+$2::interval,timeout_at=NULL,last_error=$3
 WHERE id=$1 AND status='dispatched'`, task.jobID, backoff, failure.Code)
			return err
		}

		reason := "agent_unavailable"
		if strings.HasPrefix(failure.Code, "http_4") || failure.Code == "ai_gateway" || failure.Code == "ai_task" {
			reason = "agent_failed"
		}
		if _, err := tx.Exec(ctx, `UPDATE analysis_job
 SET status='failed',finished_at=now(),last_error=$2
 WHERE id=$1 AND status='dispatched'`, task.jobID, failure.Code); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE code_usage_assessment
 SET verdict='undetermined',failure_reason=$2,updated_at=now()
 WHERE id=$1 AND verdict='pending'`, task.cuID, reason)
		return err
	})
	return true, err
}

func (s *Service) sendTask(ctx context.Context, t *dispatchTask) (string, error) {
	if t.mode == "corgi" {
		return s.sendCorgi(ctx, t)
	}
	var out struct {
		ExternalTaskID string `json:"externalTaskId"`
		TaskID         string `json:"taskId"`
		ID             string `json:"id"`
	}
	err := s.callJSON(ctx, http.MethodPost, t.endpoint, t.secret, nil, t.payload, &out)
	if err != nil {
		return "", err
	}
	if out.ExternalTaskID != "" {
		return out.ExternalTaskID, nil
	}
	if out.TaskID != "" {
		return out.TaskID, nil
	}
	return out.ID, nil
}

func (s *Service) sendCorgi(ctx context.Context, t *dispatchTask) (string, error) {
	base := t.endpoint + "/v1/projects/"
	var agent struct {
		Status  string `json:"status"`
		CardURL string `json:"cardUrl"`
	}
	if err := s.callJSON(ctx, http.MethodGet, base+t.project+"/agents/"+t.agent, t.secret, nil, nil, &agent); err != nil {
		return "", err
	}
	project, ok := strings.CutPrefix(agent.CardURL, base)
	project, found := strings.CutSuffix(project, "/agents/"+t.agent+"/.well-known/agent-card.json")
	if !ok || !found || !segment.MatchString(project) {
		return "", platform.Failure{Code: "ai_gateway", Permanent: true}
	}
	if agent.Status != "available" {
		return "", platform.Failure{Code: "agent_paused"}
	}
	target := base + project + "/agents/" + t.agent + "/http/v1/message:send"
	headers := map[string]string{
		"A2A-Version":  "1.0",
		"Content-Type": "application/a2a+json",
	}
	var out struct {
		Task *struct {
			ID     string `json:"id"`
			Status struct {
				State string `json:"state"`
			} `json:"status"`
		} `json:"task"`
	}
	reqBody := map[string]any{
		"message": map[string]any{
			"messageId": "pointer-analysis-" + t.messageID,
			"role":      "ROLE_USER",
			"parts":     []any{map[string]any{"data": t.payload}},
		},
		"configuration": map[string]bool{"returnImmediately": true},
	}
	if err := s.callJSON(ctx, http.MethodPost, target, t.secret, headers, reqBody, &out); err != nil {
		return "", err
	}
	if out.Task != nil {
		switch out.Task.Status.State {
		case "TASK_STATE_FAILED", "TASK_STATE_CANCELED", "TASK_STATE_REJECTED":
			return out.Task.ID, platform.Failure{Code: "ai_task", Permanent: true}
		}
		return out.Task.ID, nil
	}
	return "", nil
}

func (s *Service) callJSON(ctx context.Context, method, targetURL, secret string, headers map[string]string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	reqCtx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method, targetURL, body)
	if err != nil {
		return platform.ErrDestination
	}
	req.Header.Set("User-Agent", "Pointer/1.0")
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := s.http.Do(req)
	if err != nil {
		return platform.NetworkError(err)
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		seconds, _ := strconv.Atoi(res.Header.Get("Retry-After"))
		busy := res.StatusCode >= 500 || res.StatusCode == http.StatusTooManyRequests || res.StatusCode == http.StatusRequestTimeout
		return platform.Failure{
			Code:      fmt.Sprintf("http_%d", res.StatusCode),
			Permanent: !busy,
			After:     time.Duration(max(seconds, 0)) * time.Second,
		}
	}
	if out == nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, answerLimit+1))
	if err != nil {
		return platform.NetworkError(err)
	}
	if len(raw) > answerLimit {
		return platform.Failure{Code: "too_large"}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	_ = json.Unmarshal(raw, out)
	return nil
}

// ReapTimeouts marks overdue dispatched/running analysis jobs as timed_out and
// transitions their pending code_usage_assessment rows to undetermined(agent_timeout).
func (s *Service) ReapTimeouts(ctx context.Context) (int, error) {
	rows, err := s.db.Query(ctx, `SELECT id,code_usage_id FROM analysis_job
 WHERE status IN ('dispatched','running') AND timeout_at<=now()
 ORDER BY timeout_at,id LIMIT 50`)
	if err != nil {
		return 0, err
	}
	type pair struct{ jobID, cuID int64 }
	due, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (p pair, err error) {
		return p, r.Scan(&p.jobID, &p.cuID)
	})
	if err != nil {
		return 0, err
	}
	reaped := 0
	for _, p := range due {
		err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
			// Global lock order: code_usage_assessment BEFORE analysis_job.
			if _, err := tx.Exec(ctx, "SELECT FROM code_usage_assessment WHERE id=$1 FOR UPDATE", p.cuID); err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `UPDATE analysis_job
 SET status='timed_out',finished_at=now(),last_error='agent_timeout'
 WHERE id=$1 AND status IN ('dispatched','running') AND timeout_at<=now()`, p.jobID)
			if err != nil || tag.RowsAffected() == 0 {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE code_usage_assessment
 SET verdict='undetermined',failure_reason='agent_timeout',updated_at=now()
 WHERE id=$1 AND verdict='pending'`, p.cuID); err != nil {
				return err
			}
			reaped++
			return nil
		})
		if err != nil {
			return reaped, err
		}
	}
	return reaped, nil
}
