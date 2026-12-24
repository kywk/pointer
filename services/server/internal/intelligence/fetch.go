// Package intelligence collects public advisories, scores, KEV and news with
// their revisions. It never reads inventories or service data.
package intelligence

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"pointer/server/internal/platform"
)

var (
	errRedirect = platform.Failure{Code: "unapproved_redirect"}
	errTooLarge = platform.Failure{Code: "too_large"}
	errFormat   = platform.Failure{Code: "invalid_format"}
	errShrink   = platform.Failure{Code: "unexpected_shrink"}
	errTimeout  = platform.Failure{Code: "timeout"}
	// The change log no longer reaches back to the last run.
	errGap = platform.Failure{Code: "history_gap", Permanent: true}
)

// A source that sends nothing for this long has stalled.
var fetchIdle = 60 * time.Second

// fetchTime bounds a whole download by the size that it may have. It allows
// for a slow line of 256 KiB per second.
func fetchTime(limit int64) time.Duration {
	return 2*time.Minute + time.Duration(limit>>18)*time.Second
}

// fetcher is the only way this service reaches public sources. It allows HTTPS
// to approved hosts and refuses private addresses at connection time, so a
// changed DNS answer cannot reach the internal network either.
type fetcher struct{ client *http.Client }

func newFetcher(out *platform.Outbound) *fetcher {
	return &fetcher{client: &http.Client{Transport: out.Transport(60 * time.Second)}}
}

// approvedURL accepts an HTTPS address without credentials. Literal private
// addresses are refused here because a proxy would hide them from the dialer.
func approvedURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || len(raw) > 2000 {
		return nil, false
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !platform.Public(ip) {
		return nil, false
	}
	return u, true
}

type validators struct {
	ETag     string `json:"etag,omitempty"`
	Modified string `json:"modified,omitempty"`
}

// open starts a GET limited to the source host and its approved redirects. A
// nil body means the document has not changed since the given validators.
func (f *fetcher) open(ctx context.Context, s *source, raw string, v *validators, limit int64) (io.ReadCloser, error) {
	home, ok := approvedURL(s.URL)
	target, valid := approvedURL(raw)
	if !ok || !valid || target.Host != home.Host {
		return nil, platform.ErrDestination
	}
	work, cancel := context.WithTimeout(ctx, fetchTime(limit))
	started := false
	defer func() {
		if !started {
			cancel()
		}
	}()
	req, err := http.NewRequestWithContext(work, http.MethodGet, raw, nil)
	if err != nil {
		return nil, platform.ErrDestination
	}
	req.Header.Set("User-Agent", "Pointer/1.0")
	if v != nil {
		if v.ETag != "" {
			req.Header.Set("If-None-Match", v.ETag)
		} else if v.Modified != "" {
			req.Header.Set("If-Modified-Since", v.Modified)
		}
	}
	client := *f.client
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		u, ok := approvedURL(next.URL.String())
		if !ok || len(via) > 4 || u.Host != home.Host && !slices.Contains(s.RedirectHosts, strings.ToLower(u.Host)) {
			return errRedirect
		}
		return nil
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, platform.NetworkError(err)
	}
	switch {
	case res.StatusCode == http.StatusNotModified && v != nil:
		res.Body.Close()
		return nil, nil
	case res.StatusCode != http.StatusOK:
		res.Body.Close()
		return nil, platform.Failure{Code: fmt.Sprintf("http_%d", res.StatusCode)}
	case res.ContentLength > limit:
		res.Body.Close()
		return nil, errTooLarge
	}
	if v != nil {
		v.ETag, v.Modified = res.Header.Get("ETag"), res.Header.Get("Last-Modified")
	}
	started = true
	idle := time.AfterFunc(fetchIdle, cancel)
	idle.Stop()
	return &limited{ReadCloser: res.Body, left: limit, idle: idle, cancel: cancel,
		expired: func() bool { return work.Err() != nil && ctx.Err() == nil }}, nil
}

func (f *fetcher) read(ctx context.Context, s *source, raw string, v *validators, limit int64) ([]byte, error) {
	body, err := f.open(ctx, s, raw, v, limit)
	if err != nil || body == nil {
		return nil, err
	}
	defer body.Close()
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, platform.NetworkError(err)
	}
	return data, nil
}

// limited fails instead of truncating, so a cut document is never parsed as
// whole. It also ends a download that stalls or takes too long.
type limited struct {
	io.ReadCloser
	left    int64
	idle    *time.Timer
	cancel  context.CancelFunc
	expired func() bool
}

func (l *limited) Close() error {
	l.idle.Stop()
	l.cancel()
	return l.ReadCloser.Close()
}

func (l *limited) Read(p []byte) (int, error) {
	// Only waiting counts, not what the caller does between two reads.
	l.idle.Reset(fetchIdle)
	n, err := l.ReadCloser.Read(p)
	l.idle.Stop()
	if err != nil && err != io.EOF && l.expired() {
		err = errTimeout
	}
	if l.left -= int64(n); l.left < 0 {
		return 0, errTooLarge
	}
	return n, err
}
