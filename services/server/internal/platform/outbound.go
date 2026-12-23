package platform

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"
)

// ErrDestination refuses an address that nobody approved.
var ErrDestination = Failure{Code: "blocked_destination"}

// Outbound decides which addresses this service may reach. It refuses private
// addresses at connection time, so a changed DNS answer cannot lead into the
// internal network either. Hosts listed in SOURCE_INTERNAL_HOSTS are exempt.
type Outbound struct {
	internal []string
	proxy    *url.URL
}

func NewOutbound() (*Outbound, error) {
	o := &Outbound{}
	for host := range strings.SplitSeq(os.Getenv("SOURCE_INTERNAL_HOSTS"), ",") {
		if host = strings.ToLower(strings.TrimSpace(host)); host != "" {
			o.internal = append(o.internal, host)
		}
	}
	if raw := os.Getenv("SOURCE_PROXY"); raw != "" {
		var err error
		o.proxy, err = url.Parse(raw)
		if err != nil || o.proxy.Hostname() == "" || o.proxy.Scheme != "http" && o.proxy.Scheme != "https" {
			return nil, errors.New("invalid SOURCE_PROXY")
		}
	}
	return o, nil
}

// Internal tells whether the operator listed this host as part of the company.
func (o *Outbound) Internal(host string) bool {
	return slices.Contains(o.internal, strings.ToLower(host))
}

// Transport connects to internal hosts itself. The company proxy, if there is
// one, resolves and reaches every other destination. Wait bounds the time
// until an answer begins.
func (o *Outbound) Transport(wait time.Duration) *http.Transport {
	return &http.Transport{TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: wait, IdleConnTimeout: 30 * time.Second,
		MaxIdleConnsPerHost: 8, ForceAttemptHTTP2: true, DialContext: o.dial, Proxy: func(r *http.Request) (*url.URL, error) {
			if o.Internal(r.URL.Hostname()) {
				return nil, nil
			}
			return o.proxy, nil
		}}
}

func (o *Outbound) dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: 10 * time.Second}
	if !o.Internal(host) && (o.proxy == nil || !strings.EqualFold(host, o.proxy.Hostname())) {
		dialer.Control = func(_, address string, _ syscall.RawConn) error {
			if target, err := netip.ParseAddrPort(address); err != nil || !Public(target.Addr()) {
				return ErrDestination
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

func Public(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !slices.ContainsFunc(reserved, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// NetworkError drops addresses and other request details from the stored reason.
func NetworkError(err error) error {
	var failure Failure
	var timeout net.Error
	switch {
	case errors.As(err, &failure):
		return failure
	case errors.Is(err, context.Canceled):
		return err
	case errors.As(err, &timeout) && timeout.Timeout():
		return Failure{Code: "timeout"}
	}
	return Failure{Code: "network"}
}
