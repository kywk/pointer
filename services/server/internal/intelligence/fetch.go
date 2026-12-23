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
)

// fetcher is the only way this service reaches public sources. It allows HTTPS
// to approved hosts and refuses private addresses at connection time, so a
// changed DNS answer cannot reach the internal network either.
type fetcher struct{ client *http.Client }

func newFetcher() (*fetcher, error) {
	out, err := platform.NewOutbound()
	if err != nil {
		return nil, err
	}
	return &fetcher{client: &http.Client{Transport: out.Transport(60 * time.Second)}}, nil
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
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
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
	return &limited{ReadCloser: res.Body, left: limit}, nil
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

// limited fails instead of truncating, so a cut document is never parsed as whole.
type limited struct {
	io.ReadCloser
	left int64
}

func (l *limited) Read(p []byte) (int, error) {
	n, err := l.ReadCloser.Read(p)
	if l.left -= int64(n); l.left < 0 {
		return 0, errTooLarge
	}
	return n, err
}
