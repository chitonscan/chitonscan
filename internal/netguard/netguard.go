// Package netguard limits where ChitonScan will connect. The check is made on
// the address actually dialled, after the name is resolved, for the first
// request and for every redirect, so a name that resolves to a forbidden
// address is caught as well as a literal one.
package netguard

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"
)

// ErrNotAllowed is wrapped by the error of a connection to a denied address.
var ErrNotAllowed = errors.New("address not allowed")

// MaxRedirects is how many redirects a request follows.
const MaxRedirects = 3

// UserAgent is sent on every request.
const UserAgent = "ChitonScan"

// Denied reports whether ip is in one of the networks.
func Denied(nets []*net.IPNet, ip net.IP) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// control is a net.Dialer Control function: it sees the resolved address.
func control(denied []*net.IPNet) func(network, address string, _ syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip := net.ParseIP(host)
		if ip == nil || Denied(denied, ip) {
			return fmt.Errorf("%w", ErrNotAllowed)
		}
		return nil
	}
}

// NewTransport returns a transport that refuses denied addresses and ignores
// any proxy from the environment, which would bypass the check.
func NewTransport(denied []*net.IPNet, headerTimeout time.Duration) *http.Transport {
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: control(denied)}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: headerTimeout,
		MaxIdleConns:          10,
		IdleConnTimeout:       60 * time.Second,
	}
}

// CheckRedirect follows at most MaxRedirects redirects and refuses one that
// changes the scheme.
func CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > MaxRedirects {
		return errors.New("too many redirects")
	}
	if req.URL.Scheme != via[0].URL.Scheme {
		return errors.New("redirect to a different scheme")
	}
	if req.URL.Host != via[0].URL.Host {
		req.Header.Del("Authorization") // a token goes only to the host it was meant for
	}
	return nil
}

// CheckRedirectAllowed is CheckRedirect that also refuses a redirect to a host
// the allow-list does not name, so an allowed host cannot send the request
// anywhere else. An empty list allows any host.
func CheckRedirectAllowed(allowed []string) func(*http.Request, []*http.Request) error {
	if len(allowed) == 0 {
		return CheckRedirect
	}
	return func(req *http.Request, via []*http.Request) error {
		if !HostMatches(allowed, req.URL.Hostname()) {
			return errors.New("redirect to a host that is not allowed")
		}
		return CheckRedirect(req, via)
	}
}

// HostMatches reports whether host is named by one of the patterns: an exact
// name, or *.suffix, which matches any subdomain of the suffix but not the bare
// domain. Names compare without case, and a trailing dot is ignored.
func HostMatches(patterns []string, host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, p := range patterns {
		p = strings.TrimSuffix(strings.ToLower(p), ".")
		if suffix, ok := strings.CutPrefix(p, "*."); ok {
			if strings.HasSuffix(host, "."+suffix) {
				return true
			}
		} else if host == p {
			return true
		}
	}
	return false
}
