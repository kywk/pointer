package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"pointer/server/internal/platform"
)

// PublicPrompt carries a public-only prompt for CompletePublic.
type PublicPrompt struct {
	CreatedAt   time.Time
	Instruction string
	Content     string
	MessageID   string
	TaskID      *string
	SaveTask    func(string) error
}

// CompletePublic runs a public-only prompt through the configured AI provider
// under the shared ai_setting, credentials, and outbound rules.
func (a *Assistant) CompletePublic(ctx context.Context, p PublicPrompt) (text, mode, generator string, err error) {
	var s setting
	var changedAt time.Time
	var secret string
	err = pgx.BeginFunc(ctx, a.db, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT mode,endpoint,model,project,agent,credential_id,changed_at FROM ai_setting`).
			Scan(&s.Mode, &s.Endpoint, &s.Model, &s.Project, &s.Agent, &s.CredentialID, &changedAt)
		if err != nil || (!p.CreatedAt.IsZero() && p.CreatedAt.Before(changedAt)) || s.Mode == "off" || s.CredentialID == nil {
			return err
		}
		secret, err = a.auth.OpenIntegration(ctx, tx, *s.CredentialID, "ai")
		if errors.Is(err, pgx.ErrNoRows) {
			return platform.Failure{Code: "credential", Permanent: true}
		}
		return err
	})
	if err != nil {
		return "", "", "", err
	}
	if (!p.CreatedAt.IsZero() && p.CreatedAt.Before(changedAt)) || s.Mode == "off" {
		return "", "", "", errChanged
	}
	pr := provider{Assistant: a, setting: s, secret: secret}
	if s.Mode == "corgi" {
		save := p.SaveTask
		if save == nil {
			save = func(string) error { return nil }
		}
		text, err = pr.delegate(ctx, p.Instruction+"\n\n"+p.Content, p.MessageID, p.TaskID, save)
	} else {
		text, err = pr.complete(ctx, p.Instruction, p.Content)
	}
	if err != nil {
		return "", "", "", err
	}
	return text, s.Mode, s.generator(), nil
}

type provider struct {
	*Assistant
	setting
	secret string
}

const answerLimit = 2 << 20

var (
	errGateway = platform.Failure{Code: "ai_gateway", Permanent: true}
	// The agent still works. A later try asks for the same task again.
	errSlow = platform.Failure{Code: "ai_slow"}
)

// call exchanges JSON. A stored failure names the status and never repeats
// what the other side wrote, since that may contain the request.
func (p provider) call(ctx context.Context, method, url string, headers map[string]string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return platform.ErrDestination
	}
	req.Header.Set("User-Agent", "Pointer/1.0")
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if p.secret != "" {
		req.Header.Set("Authorization", "Bearer "+p.secret)
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	res, err := p.http.Do(req)
	if err != nil {
		return platform.NetworkError(err)
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		seconds, _ := strconv.Atoi(res.Header.Get("Retry-After"))
		busy := res.StatusCode >= 500 || res.StatusCode == http.StatusTooManyRequests || res.StatusCode == http.StatusRequestTimeout
		return platform.Failure{Code: fmt.Sprintf("http_%d", res.StatusCode), Permanent: !busy, After: time.Duration(max(seconds, 0)) * time.Second}
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, answerLimit+1))
	switch {
	case err != nil:
		return platform.NetworkError(err)
	case len(raw) > answerLimit:
		return platform.Failure{Code: "too_large"}
	case json.Unmarshal(raw, out) != nil:
		return errAnswer
	}
	return nil
}

// complete asks an API that follows the chat completions of OpenAI.
func (p provider) complete(ctx context.Context, instruction, content string) (string, error) {
	request := map[string]any{"model": p.Model, "messages": []map[string]string{{"role": "system", "content": instruction}, {"role": "user", "content": content}},
		"response_format": map[string]string{"type": "json_object"}}
	var out struct {
		Choices []struct {
			Message struct {
				Content string
				Refusal *string
			}
			FinishReason string `json:"finish_reason"`
		}
	}
	err := p.call(ctx, http.MethodPost, p.Endpoint+"/chat/completions", nil, request, &out)
	if f, ok := err.(platform.Failure); ok && (f.Code == "http_400" || f.Code == "http_422") {
		// Not every compatible server knows this option. The instruction asks for JSON anyway.
		delete(request, "response_format")
		err = p.call(ctx, http.MethodPost, p.Endpoint+"/chat/completions", nil, request, &out)
	}
	switch {
	case err != nil:
		return "", err
	case len(out.Choices) == 0:
		return "", errAnswer
	case out.Choices[0].Message.Refusal != nil || out.Choices[0].FinishReason == "content_filter":
		return "", platform.Failure{Code: "ai_refused", Permanent: true}
	case out.Choices[0].FinishReason == "length":
		return "", platform.Failure{Code: "ai_cut"}
	}
	return out.Choices[0].Message.Content, nil
}

type part struct {
	Text string          `json:"text,omitempty"`
	Data json.RawMessage `json:"data,omitempty"`
}

type task struct {
	ID     string
	Status struct {
		State   string
		Message *struct{ Parts []part }
	}
	Artifacts []struct{ Parts []part }
}

// delegate hands the work to an agent behind a Corgi gateway with A2A 1.0. The
// message number stays the same over all tries, and a known task is only asked
// for, so the agent does not work twice.
func (p provider) delegate(ctx context.Context, content, message string, known *string, keep func(string) error) (string, error) {
	base := p.Endpoint + "/v1/projects/"
	var agent struct{ Status, CardURL string }
	if err := p.call(ctx, http.MethodGet, base+p.Project+"/agents/"+p.Agent, nil, nil, &agent); err != nil {
		return "", err
	}
	// The gateway answers with its own number for the project. Any other
	// address would take the key elsewhere.
	project, ok := strings.CutPrefix(agent.CardURL, base)
	project, found := strings.CutSuffix(project, "/agents/"+p.Agent+"/.well-known/agent-card.json")
	if !ok || !found || !segment.MatchString(project) {
		return "", errGateway
	}
	if agent.Status != "available" {
		return "", platform.Failure{Code: "ai_paused"}
	}
	target, headers := base+project+"/agents/"+p.Agent+"/http/v1/", map[string]string{"A2A-Version": "1.0"}
	var t task
	if known == nil {
		var out struct {
			Task    *task
			Message *struct{ Parts []part }
		}
		headers["Content-Type"] = "application/a2a+json"
		err := p.call(ctx, http.MethodPost, target+"message:send", headers, map[string]any{
			"message":       map[string]any{"messageId": "pointer-" + message, "role": "ROLE_USER", "parts": []any{map[string]any{"data": map[string]string{"text": content}}}},
			"configuration": map[string]bool{"returnImmediately": true}}, &out)
		if err != nil {
			return "", err
		}
		if out.Message != nil {
			return written(out.Message.Parts)
		}
		if out.Task == nil || !segment.MatchString(out.Task.ID) {
			return "", errAnswer
		}
		t = *out.Task
		if err = keep(t.ID); err != nil {
			return "", err
		}
		delete(headers, "Content-Type")
	} else {
		t.ID = *known
	}
	for wait, end := time.Second, time.Now().Add(10*time.Minute); ; wait = min(wait*3/2, 15*time.Second) {
		switch t.Status.State {
		case "TASK_STATE_COMPLETED":
			var parts []part
			for _, a := range t.Artifacts {
				parts = append(parts, a.Parts...)
			}
			if len(parts) == 0 && t.Status.Message != nil {
				parts = t.Status.Message.Parts
			}
			return written(parts)
		case "TASK_STATE_FAILED", "TASK_STATE_CANCELED", "TASK_STATE_REJECTED":
			return "", platform.Failure{Code: "ai_task", Permanent: true}
		case "TASK_STATE_INPUT_REQUIRED", "TASK_STATE_AUTH_REQUIRED":
			// Nobody is there to answer. The agent does not fit this work.
			return "", platform.Failure{Code: "ai_question", Permanent: true}
		}
		if time.Now().After(end) {
			return "", errSlow
		}
		if t.Status.State != "" {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(wait):
			}
		}
		id := t.ID
		t = task{}
		if err := p.call(ctx, http.MethodGet, target+"tasks/"+id, headers, nil, &t); err != nil {
			return "", err
		}
		if t.ID != id || t.Status.State == "" {
			return "", errAnswer
		}
	}
}

// written finds the text in the parts. An agent may return the object itself,
// or wrap the text the way the request did.
func written(parts []part) (string, error) {
	for _, p := range parts {
		if p.Text != "" {
			return p.Text, nil
		}
		var wrapped struct{ Text, Summary string }
		var text string
		switch {
		case len(p.Data) == 0:
		case json.Unmarshal(p.Data, &text) == nil:
			return text, nil
		case json.Unmarshal(p.Data, &wrapped) == nil && wrapped.Summary == "" && wrapped.Text != "":
			return wrapped.Text, nil
		default:
			return string(p.Data), nil
		}
	}
	return "", errAnswer
}
