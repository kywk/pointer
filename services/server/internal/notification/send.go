package notification

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pointer/server/internal/identity"
	"pointer/server/internal/platform"
)

// Sender delivers to mail and Slack. Each address has its own attempts.
type Sender struct {
	DB   *pgxpool.Pool
	Auth *identity.Server
	// Slack is the base address of the Slack Web API or of a gateway to it.
	Slack string
	HTTP  *http.Client
}

// NewSender reads where Slack is. A company gateway can take its place.
func NewSender(db *pgxpool.Pool, auth *identity.Server) (*Sender, error) {
	base := os.Getenv("SLACK_API_URL")
	if base == "" {
		base = "https://slack.com/api"
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid SLACK_API_URL")
	}
	client := newClient()
	if raw := os.Getenv("SOURCE_PROXY"); raw != "" {
		// Everything that leaves the company takes the same way.
		proxy, err := url.Parse(raw)
		if err != nil || proxy.Hostname() == "" {
			return nil, errors.New("invalid SOURCE_PROXY")
		}
		client.Transport.(*http.Transport).Proxy = http.ProxyURL(proxy)
	}
	return &Sender{DB: db, Auth: auth, Slack: strings.TrimRight(base, "/"), HTTP: client}, nil
}

// retries are the pauses after each failure. The first try comes on top.
var retries = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour}

const (
	timeout = 25 * time.Second
	lease   = time.Minute // Longer than any attempt can take.
)

// failure explains an attempt without repeating what the other side wrote.
// Unknown means that the message was handed over before the answer got lost.
type failure struct {
	code    string
	unknown bool
}

func (f failure) Error() string { return f.code }

// Consume delivers whatever is due with a few attempts at the same time.
func (s *Sender) Consume(ctx context.Context) {
	done := make(chan struct{})
	const lanes = 4
	for range lanes {
		go func() {
			defer func() { done <- struct{}{} }()
			for ctx.Err() == nil {
				worked := false
				if platform.Ready(ctx, s.DB) {
					var err error
					if worked, err = s.Next(ctx); err != nil && ctx.Err() == nil {
						log.Print("notification delivery unavailable")
					}
				}
				if !worked {
					select {
					case <-ctx.Done():
					case <-time.After(time.Second):
					}
				}
			}
		}()
	}
	for range lanes {
		<-done
	}
}

// parcel is one claimed delivery with all that its attempt needs.
type parcel struct {
	id, version, notification int64
	channel, target, secret   string
	tries, number             int
	mail                      *mailServer
	text                      text
}

// Next tries one due delivery and reports whether there was one.
func (s *Sender) Next(ctx context.Context) (worked bool, err error) {
	if err = pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error { return s.abandoned(ctx, tx) }); err != nil {
		return false, err
	}
	var p *parcel
	if err = pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		p, worked, err = s.claim(ctx, tx)
		return err
	}); err != nil || p == nil {
		return worked, err
	}
	// An attempt that has begun ends on its own, even while the worker stops.
	attempt, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	var receipt string
	if p.channel == "mail" {
		receipt, err = p.mail.send(attempt, p)
	} else {
		receipt, err = s.slack(attempt, p)
	}
	after, done := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer done()
	return true, pgx.BeginFunc(after, s.DB, func(tx pgx.Tx) error { return s.finish(after, tx, p, receipt, err) })
}

// abandoned settles attempts whose worker disappeared. The other side may have
// accepted the message, so nothing is sent again without a person.
func (s *Sender) abandoned(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `WITH d AS (UPDATE delivery SET state='unknown',version=version+1,lease_until=NULL,error='interrupted',finished_at=now()
  WHERE id IN (SELECT id FROM delivery WHERE state='sending' AND lease_until<now() FOR UPDATE SKIP LOCKED) RETURNING id,channel),
 a AS (UPDATE delivery_attempt t SET finished_at=now(),result='unknown',error='interrupted' FROM d WHERE t.delivery_id=d.id AND t.finished_at IS NULL)
 SELECT DISTINCT channel FROM d`)
	if err != nil {
		return err
	}
	channels, err := pgx.CollectRows(rows, pgx.RowTo[string])
	for _, channel := range channels {
		if err = alarm(ctx, tx, channel); err != nil {
			return err
		}
	}
	return err
}

func (s *Sender) claim(ctx context.Context, tx pgx.Tx) (*parcel, bool, error) {
	p := parcel{}
	var audience, slackCredential *int64
	var owners, wanted, relevant bool
	err := tx.QueryRow(ctx, `SELECT d.id,d.version,d.notification_id,d.channel,d.target,d.tries,(SELECT count(*) FROM delivery_attempt WHERE delivery_id=d.id),
 n.audience_id,n.owners,n.kind,coalesce(v.key,''),coalesce(n.score::float8,0),n.kev,s.mail,s.slack_credential_id,
 CASE n.kind WHEN 'alert' THEN EXISTS(SELECT FROM notification_alert x JOIN alert a ON a.id=x.alert_id WHERE x.notification_id=n.id AND a.closed_at IS NULL)
  WHEN 'reminder' THEN EXISTS(SELECT FROM notification_alert x JOIN alert a ON a.id=x.alert_id WHERE x.notification_id=n.id AND a.state='open') ELSE true END
 FROM delivery d JOIN notification n ON n.id=d.notification_id LEFT JOIN vulnerability v ON v.id=n.vulnerability_id CROSS JOIN notification_setting s
 WHERE d.state='pending' AND d.next_at<=now() ORDER BY d.next_at,d.id LIMIT 1 FOR UPDATE OF d SKIP LOCKED`).
		Scan(&p.id, &p.version, &p.notification, &p.channel, &p.target, &p.tries, &p.number, &audience, &owners, &p.text.kind, &p.text.key, &p.text.score, &p.text.kev,
			&p.mail, &slackCredential, &relevant)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	p.text.link = fmt.Sprintf("%s/notifications/%d", s.Auth.Origin(), p.notification)
	// The settings and the alert may have changed since the first try.
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM audience_targets($1,$2) WHERE channel=$3 AND target=$4)", audience, owners, p.channel, p.target).Scan(&wanted); err != nil {
		return nil, false, err
	}
	reason := ""
	switch {
	case p.channel == "mail" && p.mail == nil || p.channel == "slack" && slackCredential == nil:
		reason = "channel_off"
	case !relevant:
		reason = "no_longer_needed"
	case !wanted && p.text.kind != "test":
		reason = "not_a_recipient"
	}
	if reason != "" {
		_, err = tx.Exec(ctx, "UPDATE delivery SET state='skipped',version=version+1,next_at=NULL,error=$2,finished_at=now() WHERE id=$1", p.id, reason)
		return nil, true, err
	}
	switch {
	case p.channel == "slack":
		p.secret, err = s.Auth.OpenIntegration(ctx, tx, *slackCredential, "slack")
	case p.mail.CredentialID != nil:
		p.secret, err = s.Auth.OpenIntegration(ctx, tx, *p.mail.CredentialID, "smtp")
	}
	// Without its credential, the attempt fails like any other.
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, err
	}
	p.version++
	p.number++
	p.tries++
	_, err = tx.Exec(ctx, `WITH a AS (INSERT INTO delivery_attempt(delivery_id,number,account_id) SELECT id,$3,CASE WHEN tries=0 THEN started_by END FROM delivery WHERE id=$1)
 UPDATE delivery SET state='sending',version=$2,tries=$4,next_at=NULL,lease_until=now()+$5*interval '1 second',error=NULL,finished_at=NULL WHERE id=$1`,
		p.id, p.version, p.number, p.tries, lease.Seconds())
	return &p, true, err
}

// finish records the outcome unless the attempt was declared abandoned.
func (s *Sender) finish(ctx context.Context, tx pgx.Tx, p *parcel, receipt string, cause error) error {
	state, code := "sent", (*string)(nil)
	var wait *float64
	if cause != nil {
		var f failure
		if !errors.As(cause, &f) {
			f = failure{code: "failed"}
		}
		code = &f.code
		switch {
		case f.unknown:
			state = "unknown"
		case p.tries <= len(retries):
			state = "pending"
			seconds := retries[p.tries-1].Seconds()
			wait = &seconds
		default:
			state = "failed"
		}
	}
	result := state
	if state == "pending" {
		result = "failed"
	}
	tag, err := tx.Exec(ctx, `UPDATE delivery SET state=$3,version=version+1,lease_until=NULL,receipt=coalesce(nullif($4,''),receipt),error=$5,
  next_at=now()+$6::float8*interval '1 second',finished_at=CASE WHEN $6::float8 IS NULL THEN now() END WHERE id=$1 AND version=$2 AND state='sending'`,
		p.id, p.version, state, receipt, code, wait)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	if _, err = tx.Exec(ctx, "UPDATE delivery_attempt SET finished_at=now(),result=$3,error=$4 WHERE delivery_id=$1 AND number=$2", p.id, p.number, result, code); err != nil {
		return err
	}
	if slices.Contains([]string{"failed", "unknown"}, state) {
		return alarm(ctx, tx, p.channel)
	}
	return nil
}
