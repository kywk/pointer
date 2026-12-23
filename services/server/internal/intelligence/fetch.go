// Package intelligence collects public advisories, scores, KEV and news with
// their revisions. It never reads inventories or service data.
package intelligence

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"pointer/server/internal/platform"
)

var (
	errDestination = platform.Failure{Code: "blocked_destination"}
	errRedirect    = platform.Failure{Code: "unapproved_redirect"}
	errTooLarge    = platform.Failure{Code: "too_large"}
	errFormat      = platform.Failure{Code: "invalid_format"}
	errShrink      = platform.Failure{Code: "unexpected_shrink"}
)

// fetcher is the only way this service reaches public sources. It allows HTTPS
// to approved hosts and refuses private addresses at connection time, so a
// changed DNS answer cannot reach the internal network either.
type fetcher struct {
	client   *http.Client
	internal []string
}

func newFetcher() (*fetcher, error) {
	f := &fetcher{}
	for host := range strings.SplitSeq(os.Getenv("SOURCE_INTERNAL_HOSTS"), ",") {
		if host = strings.ToLower(strings.TrimSpace(host)); host != "" {
			f.internal = append(f.internal, host)
		}
	}
	transport := &http.Transport{TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout: 30 * time.Second, MaxIdleConnsPerHost: 8, ForceAttemptHTTP2: true, DialContext: f.dial}
	if raw := os.Getenv("SOURCE_PROXY"); raw != "" {
		proxy, err := url.Parse(raw)
		if err != nil || proxy.Hostname() == "" || proxy.Scheme != "http" && proxy.Scheme != "https" {
			return nil, errors.New("invalid SOURCE_PROXY")
		}
		// The company proxy resolves and reaches destinations. Only it is dialed.
		transport.Proxy = http.ProxyURL(proxy)
		transport.DialContext = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	f.client = &http.Client{Transport: transport}
	return f, nil
}

func (f *fetcher) dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: 10 * time.Second}
	if !slices.Contains(f.internal, strings.ToLower(host)) {
		dialer.Control = func(_, address string, _ syscall.RawConn) error {
			if target, err := netip.ParseAddrPort(address); err != nil || !public(target.Addr()) {
				return errDestination
			}
			return nil
		}
	}
	return dialer.DialContext(ctx, network, address)
}

// Ranges that are routable by type but still lead to local or embedded addresses.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2002::/16"),
}

func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !slices.ContainsFunc(reserved, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// approvedURL accepts an HTTPS address without credentials. Literal private
// addresses are refused here because a proxy would hide them from dial.
func approvedURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || len(raw) > 2000 {
		return nil, false
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !public(ip) {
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
		return nil, errDestination
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, errDestination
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
		return nil, networkError(err)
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
		return nil, networkError(err)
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

// networkError drops addresses and other request details from the stored reason.
func networkError(err error) error {
	var failure platform.Failure
	var timeout net.Error
	switch {
	case errors.As(err, &failure):
		return failure
	case errors.Is(err, context.Canceled):
		return err
	case errors.As(err, &timeout) && timeout.Timeout():
		return platform.Failure{Code: "timeout"}
	}
	return platform.Failure{Code: "network"}
}
