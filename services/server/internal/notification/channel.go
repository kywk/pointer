package notification

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/smtp"
	"net/textproto"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// text holds all that may leave Pointer: a public identifier, how severe it is
// and a link that asks for a sign-in. Services, versions and progress stay out.
type text struct {
	kind, key, link string
	score           float64
	kev             bool
}

func (t text) subject() string {
	switch t.kind {
	case "alert":
		return t.key + " " + t.severity()
	case "reminder":
		return "再次提醒 " + t.key + " " + t.severity()
	case "daily":
		return "每日摘要"
	case "weekly":
		return "每週摘要"
	case "warning":
		return "待確認情資預警"
	case "backup":
		return "資料庫備份逾期"
	case "matching":
		return "風險比對失敗"
	case "recovery":
		return "系統已從備份還原"
	case "test":
		return "測試通知"
	}
	return "系統通知"
}

func (t text) severity() string {
	var words []string
	if t.kev {
		words = append(words, "已遭利用")
	}
	if t.score > 0 {
		words = append(words, fmt.Sprintf("CVSS %.1f", t.score))
	}
	return "（" + strings.Join(append([]string{"重大"}, words...), "，") + "）"
}

func (t text) body() string {
	return t.subject() + "\n登入 Pointer 查看內容：" + t.link + "\n"
}

// mailServer is the relay that the system administrator entered.
type mailServer struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Security     string `json:"security"` // starttls, tls or none.
	Username     string `json:"username"`
	Sender       string `json:"sender"`
	CredentialID *int64 `json:"credentialId"`
}

// send hands one message to the relay. The Message-ID stays the same for all
// attempts, so a mailbox can recognize a repeated one.
func (m *mailServer) send(ctx context.Context, p *parcel) (receipt string, err error) {
	address := net.JoinHostPort(m.Host, strconv.Itoa(m.Port))
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return "", failure{code: "connect_failed"}
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	secure := &tls.Config{ServerName: m.Host, MinVersion: tls.VersionTLS12}
	if m.Security == "tls" {
		wrapped := tls.Client(conn, secure)
		if err = wrapped.HandshakeContext(ctx); err != nil {
			return "", failure{code: "tls_failed"}
		}
		conn = wrapped
	}
	client, err := smtp.NewClient(conn, m.Host)
	if err != nil {
		return "", refused(err)
	}
	site, _ := url.Parse(p.text.link)
	if err = client.Hello(site.Hostname()); err != nil {
		return "", refused(err)
	}
	if m.Security == "starttls" {
		if err = client.StartTLS(secure); err != nil {
			return "", failure{code: "tls_failed"}
		}
	}
	if m.Username != "" {
		if p.secret == "" {
			return "", failure{code: "credential_missing"}
		}
		if err = client.Auth(smtp.PlainAuth("", m.Username, p.secret, m.Host)); err != nil {
			return "", failure{code: "sign_in_failed"}
		}
	}
	if err = client.Mail(m.Sender); err != nil {
		return "", refused(err)
	}
	if err = client.Rcpt(p.target); err != nil {
		return "", refused(err)
	}
	// smtp.Client.Data combines the final write and the reply in Close.
	// Separate them so a slow or lost reply cannot change the dispatch time.
	if err = client.Text.PrintfLine("DATA"); err != nil {
		return "", refused(err)
	}
	if _, _, err = client.Text.ReadResponse(354); err != nil {
		return "", refused(err)
	}
	id := fmt.Sprintf("<delivery-%d@%s>", p.id, site.Hostname())
	var body bytes.Buffer
	fmt.Fprintf(&body, "From: Pointer <%s>\r\nTo: <%s>\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: %s\r\nAuto-Submitted: auto-generated\r\n"+
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n",
		m.Sender, p.target, mime.BEncoding.Encode("utf-8", "[Pointer] "+p.text.subject()), time.Now().Format(time.RFC1123Z), id)
	encoded := base64.StdEncoding.EncodeToString([]byte(p.text.body()))
	for len(encoded) > 76 {
		body.WriteString(encoded[:76] + "\r\n")
		encoded = encoded[76:]
	}
	body.WriteString(encoded + "\r\n")
	w := client.Text.DotWriter()
	if _, err = w.Write(body.Bytes()); err != nil {
		return "", refused(err)
	}
	// From here on the relay may keep the message although its answer is lost.
	if err = w.Close(); err != nil {
		return "", failure{code: refused(err).code, unknown: true}
	}
	p.markDispatched()
	if _, _, err = client.Text.ReadResponse(250); err != nil {
		f := refused(err)
		f.unknown = !strings.HasPrefix(f.code, "smtp_")
		return "", f
	}
	client.Quit()
	return id, nil
}

// refused keeps only the number that a mail server answered.
func refused(err error) failure {
	var answer *textproto.Error
	if errors.As(err, &answer) {
		return failure{code: fmt.Sprintf("smtp_%d", answer.Code)}
	}
	var slow net.Error
	if errors.As(err, &slow) && slow.Timeout() {
		return failure{code: "timeout"}
	}
	return failure{code: "connection_lost"}
}

func (p *parcel) markDispatched() {
	now := time.Now()
	p.dispatched.CompareAndSwap(nil, &now)
}

var slackCode = regexp.MustCompile(`^[a-z_]{1,40}$`)

func (s *Sender) slack(ctx context.Context, p *parcel) (receipt string, err error) {
	if p.secret == "" {
		return "", failure{code: "credential_missing"}
	}
	content, _ := json.Marshal(map[string]any{"channel": p.target, "text": "[Pointer] " + p.text.body(), "unfurl_links": false, "unfurl_media": false})
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(i httptrace.WroteRequestInfo) {
		if i.Err == nil {
			p.markDispatched()
		}
	}})
	req, err := http.NewRequestWithContext(ctx, "POST", s.Slack+"/chat.postMessage", bytes.NewReader(content))
	if err != nil {
		return "", failure{code: "connect_failed"}
	}
	// The body must not be sent twice behind our back.
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+p.secret)
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	res, err := s.HTTP.Do(req)
	if err != nil {
		if p.dispatched.Load() != nil {
			return "", failure{code: "answer_lost", unknown: true}
		}
		return "", failure{code: "connect_failed"}
	}
	defer res.Body.Close()
	var answer struct {
		OK                 bool
		Error, Channel, TS string
	}
	err = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&answer)
	switch {
	case res.StatusCode != 200:
		return "", failure{code: fmt.Sprintf("http_%d", res.StatusCode)}
	case err != nil:
		return "", failure{code: "answer_lost", unknown: true}
	case answer.OK:
		return answer.Channel + ":" + answer.TS, nil
	case slackCode.MatchString(answer.Error):
		return "", failure{code: answer.Error}
	}
	return "", failure{code: "refused"}
}

// newClient builds the HTTP client for Slack. It follows no redirect, so the
// token cannot reach another host.
func newClient() *http.Client {
	return &http.Client{Transport: &http.Transport{TLSHandshakeTimeout: 10 * time.Second, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		MaxIdleConnsPerHost: 4, IdleConnTimeout: time.Minute, ForceAttemptHTTP2: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
