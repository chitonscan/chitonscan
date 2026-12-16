// Package netguard decides where the service may connect when it fetches an artefact or sends a callback, so that a
// submitter cannot use it to reach the cluster, the host or a private network.
package netguard

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
)

// The refusals. Their texts never hold the address or host refused.
var (
	ErrBadAddress     = errors.New("netguard: bad address")
	ErrHostNotAllowed = errors.New("netguard: host not allowed")
	ErrDenied         = errors.New("netguard: address denied")
	ErrRedirects      = errors.New("netguard: too many redirects")
)

// Resolver looks a host's addresses up.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Dialer connects to an address the guard has checked.
type Dialer func(ctx context.Context, network, address string) (net.Conn, error)

// Option changes a Guard.
type Option func(*Guard)

// WithNetwork replaces the resolver and the connect, for tests that serve on this host. Every address is still checked
// before dial is called.
func WithNetwork(r Resolver, dial Dialer) Option {
	return func(g *Guard) { g.resolver, g.dial = r, dial }
}

// Guard holds the deployment's outbound rules.
type Guard struct {
	cluster, deny, allow []netip.Prefix
	allowHosts           []string // net.allow's host names
	allowedHosts         []string // net.allowed_hosts
	ports                []int
	http, ipLiterals     bool
	roots                *x509.CertPool // nil: the system roots
	resolver             Resolver
	dial                 Dialer // nil: a net.Dialer that checks the address again
}

// New reads the deployment's network rules and net.ca.
func New(dep *config.Deployment, opts ...Option) (*Guard, error) {
	g := &Guard{
		cluster: dep.ClusterNets, deny: dep.DenyNets, allow: dep.AllowNets,
		allowHosts: dep.AllowHosts, allowedHosts: dep.Net.AllowedHosts, ports: dep.Net.EgressPorts,
		http: dep.Net.AllowHTTP, ipLiterals: dep.Net.AllowIPLiterals,
		resolver: net.DefaultResolver,
	}
	if dep.Net.CA != "" {
		pem, err := os.ReadFile(dep.Net.CA)
		if err != nil {
			return nil, fmt.Errorf("net.ca: %w", err)
		}
		if g.roots, err = x509.SystemCertPool(); err != nil {
			return nil, fmt.Errorf("net.ca: reading the system roots: %w", err)
		}
		if !g.roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("net.ca: no certificate found")
		}
	}
	for _, o := range opts {
		o(g)
	}
	return g, nil
}

// CheckURL checks what a URL says, without looking its host up: the scheme, no user information, no bare address, the
// port and the host allow-list.
func (g *Guard) CheckURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" || u.Hostname() == "" {
		return nil, ErrBadAddress
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !g.http) {
		return nil, ErrBadAddress
	}
	if _, err := netip.ParseAddr(u.Hostname()); err == nil && !g.ipLiterals {
		return nil, ErrBadAddress
	}
	port, err := strconv.Atoi(portOf(u))
	if err != nil || !slices.Contains(g.ports, port) {
		return nil, ErrBadAddress
	}
	if len(g.allowedHosts) > 0 && !matchHost(g.allowedHosts, u.Hostname()) {
		return nil, ErrHostNotAllowed
	}
	return u, nil
}

// CheckAddrs looks host up and refuses it if any of its addresses is denied.
func (g *Guard) CheckAddrs(ctx context.Context, host string) error {
	_, err := g.resolve(ctx, host)
	return err
}

func (g *Guard) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else if addrs, err = g.resolver.LookupNetIP(ctx, "ip", host); err != nil {
		return nil, fmt.Errorf("netguard: looking the host up: %w", err)
	}
	if len(addrs) == 0 {
		return nil, errors.New("netguard: the host has no address")
	}
	allowed := matchHost(g.allowHosts, host)
	out := make([]netip.Addr, len(addrs))
	for i, a := range addrs {
		if g.denied(a, allowed) {
			return nil, ErrDenied
		}
		out[i] = a.Unmap()
	}
	return out, nil
}

// denied reports whether a may not be connected to. allowed is whether net.allow names the host.
func (g *Guard) denied(a netip.Addr, allowed bool) bool {
	// A prefix contains no address with a zone, so the zone goes before any range is looked at.
	a = a.WithZone("").Unmap()
	switch {
	// Never, whatever net.allow says. The unspecified address reaches this host.
	case !a.IsValid(), a.IsUnspecified(), a.IsLoopback(), a.IsLinkLocalUnicast(), contains(g.cluster, a):
		return true
	case allowed, contains(g.allow, a):
		return false
	default:
		return contains(g.deny, a)
	}
}

// Client returns an HTTP client that connects only where the guard allows. timeout bounds the connect, the TLS
// handshake and the wait for response headers, not the body. Up to redirects redirects are followed; with none, a
// redirect is the response.
func (g *Guard) Client(timeout time.Duration, redirects int) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 nil, // nothing connects on the service's behalf
			DialContext:           g.dialContext(timeout),
			TLSClientConfig:       &tls.Config{RootCAs: g.roots, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   timeout,
			ResponseHeaderTimeout: timeout,
			DisableCompression:    true, // an artefact is scanned as its host holds it
			ForceAttemptHTTP2:     true,
			IdleConnTimeout:       time.Minute,
		},
		CheckRedirect: g.checkRedirect(redirects),
	}
}

func (g *Guard) dialContext(timeout time.Duration) Dialer {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, ErrBadAddress
		}
		if n, err := strconv.Atoi(port); err != nil || !slices.Contains(g.ports, n) {
			return nil, ErrDenied
		}
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		addrs, err := g.resolve(ctx, host)
		if err != nil {
			return nil, err
		}
		dial := g.dial
		if dial == nil {
			dial = g.dialer(timeout/time.Duration(len(addrs)), matchHost(g.allowHosts, host)).DialContext
		}
		// The address dialled is one that was checked, so no second lookup can change it.
		for _, a := range addrs {
			var conn net.Conn
			if conn, err = dial(ctx, network, net.JoinHostPort(a.String(), port)); err == nil {
				return conn, nil
			}
		}
		return nil, err
	}
}

// dialer is the default connect. It checks the address again as the connection is made.
func (g *Guard) dialer(timeout time.Duration, allowed bool) *net.Dialer {
	return &net.Dialer{Timeout: timeout, Control: g.control(allowed)}
}

// control checks the address of every connection just before it is made.
func (g *Guard) control(allowed bool) func(string, string, syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || g.denied(ap.Addr(), allowed) || !slices.Contains(g.ports, int(ap.Port())) {
			return ErrDenied
		}
		return nil
	}
}

func (g *Guard) checkRedirect(redirects int) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if redirects == 0 {
			return http.ErrUseLastResponse
		}
		if len(via) > redirects {
			return ErrRedirects
		}
		if _, err := g.CheckURL(req.URL.String()); err != nil {
			return err
		}
		first := via[0].URL
		if req.URL.Scheme != first.Scheme {
			return ErrBadAddress
		}
		// The library copies the first request's headers to every redirect, so the whole chain is looked at: once it
		// has left the first origin, no credential is sent again, even back to it.
		crossed := !sameOrigin(first, req.URL) ||
			slices.ContainsFunc(via, func(r *http.Request) bool { return !sameOrigin(first, r.URL) })
		if crossed {
			for _, h := range []string{"Authorization", "Cookie", "Proxy-Authorization"} {
				req.Header.Del(h)
			}
		}
		req.Header.Del("Referer") // an artefact's URL may hold a credential in its query
		return nil
	}
}

func portOf(u *url.URL) string {
	switch {
	case u.Port() != "":
		return u.Port()
	case u.Scheme == "http":
		return "80"
	default:
		return "443"
	}
}

func sameOrigin(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && normalHost(a.Hostname()) == normalHost(b.Hostname()) && portOf(a) == portOf(b)
}

func normalHost(h string) string { return strings.TrimSuffix(strings.ToLower(h), ".") }

// matchHost reports whether host is one of patterns: exactly, or under the suffix of a *.suffix.
func matchHost(patterns []string, host string) bool {
	host = normalHost(host)
	return slices.ContainsFunc(patterns, func(p string) bool {
		p = normalHost(p)
		if suffix, ok := strings.CutPrefix(p, "*"); ok && strings.HasPrefix(suffix, ".") {
			return len(host) > len(suffix) && strings.HasSuffix(host, suffix)
		}
		return host == p
	})
}

func contains(prefixes []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(a) })
}
