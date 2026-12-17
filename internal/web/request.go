package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/problem"
)

type ctxKey int

const addrKey ctxKey = iota

// withClientAddr puts the request's source address in its context. It is the peer's, unless the peer is one of
// web.trusted_proxies, and then it is the right-most X-Forwarded-For address that is not (the peer's, if all are). With
// no trusted proxy the header is ignored, so a client cannot choose its own address.
func withClientAddr(dep *config.Deployment, next http.Handler) http.Handler {
	var trusted []netip.Prefix
	if dep != nil {
		trusted = dep.TrustedNets
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), addrKey, clientAddr(r, trusted))))
	})
}

func inAny(a netip.Addr, nets []netip.Prefix) bool {
	for _, n := range nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

func clientAddr(r *http.Request, trusted []netip.Prefix) netip.Addr {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	addr := peer.Addr().Unmap()
	if len(trusted) == 0 || !inAny(addr, trusted) {
		return addr
	}
	// Right to left: the first address that is not a trusted proxy is the client.
	var hops []string
	for _, h := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(h, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return addr // a header that is not addresses is not believed
		}
		if a = a.Unmap(); !inAny(a, trusted) {
			return a
		}
	}
	return addr
}

// source is the request's source address, which the throttle counts and the audit log records.
func source(r *http.Request) netip.Addr {
	a, _ := r.Context().Value(addrKey).(netip.Addr)
	return a
}

func actor(r *http.Request, p identity.Principal) identity.Actor {
	return identity.Actor{Principal: p, Source: source(r)}
}

// securityHeaders are on every response.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

// authorise authenticates the request and checks that it may reach the route. A session that owes a password change
// reaches only the password route, and one that owes its second factor only sign-in's second step.
func (s *Server) authorise(r *http.Request, n need) (identity.Principal, error) {
	p, err := s.Identity.Authenticate(r)
	switch {
	case errors.Is(err, identity.ErrInvalidCredentials):
		if r.Header.Get("Authorization") == "" {
			if _, cerr := r.Cookie(identity.CookieName); cerr != nil {
				return p, problem.New(problem.MissingCredentials)
			}
		}
		return p, problem.New(problem.InvalidCredentials)
	case err != nil:
		return p, fromIdentity(err)
	case p.Kind != identity.KindSession:
		return p, problem.New(problem.PermissionInsufficient) // a token is for /v1
	}
	switch {
	case n == needPending:
		if !p.MFAPending {
			return p, problem.New(problem.PermissionInsufficient)
		}
		return p, nil
	case p.MFAPending:
		return p, problem.New(problem.MFARequired)
	case p.PasswordChange && n != needPassword:
		return p, problem.New(problem.PasswordChangeRequired)
	}
	ok := true
	switch n {
	case needAdmin:
		ok = p.IsAdmin
	case needAccountAdmin:
		ok = p.IsAccountAdmin
	case needEitherAdmin:
		ok = p.IsAdmin || p.IsAccountAdmin
	}
	if !ok {
		return p, problem.New(problem.PermissionInsufficient)
	}
	return p, nil
}

// fromIdentity is what a failure of identity means to the caller.
func fromIdentity(err error) error {
	var mapped *identity.MappedError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &mapped):
		return problem.With(problem.Mapped, strings.Join(mapped.Claims, ", "))
	case errors.Is(err, identity.ErrInvalidCredentials):
		return problem.New(problem.InvalidCredentials)
	case errors.Is(err, identity.ErrThrottled):
		return problem.New(problem.TooManyAttempts)
	case errors.Is(err, identity.ErrGroupForbidden):
		return problem.New(problem.GroupForbidden)
	case errors.Is(err, identity.ErrPermissionInsufficient), errors.Is(err, identity.ErrForbidden):
		return problem.New(problem.PermissionInsufficient)
	case errors.Is(err, identity.ErrUnavailable):
		return problem.Down(problem.DepDatabase, err)
	case errors.Is(err, identity.ErrNotFound):
		return problem.New(problem.NotFound)
	case errors.Is(err, identity.ErrExists):
		return problem.New(problem.Exists)
	case errors.Is(err, identity.ErrBadName):
		return problem.New(problem.BadName)
	case errors.Is(err, identity.ErrBadLevel):
		return problem.New(problem.BadLevel)
	case errors.Is(err, identity.ErrLocalAccountsOff):
		return problem.New(problem.LocalAccountsOff)
	case errors.Is(err, identity.ErrNotLocal):
		return problem.New(problem.NotLocal)
	case errors.Is(err, identity.ErrProviderOwned):
		return problem.New(problem.ProviderOwned)
	case errors.Is(err, identity.ErrMFAEnforced):
		return problem.New(problem.MFAEnforced)
	case errors.Is(err, identity.ErrPasswordTooShort):
		return problem.New(problem.BadPassword)
	case errors.Is(err, identity.ErrBadExpiry):
		return problem.New(problem.BadExpiry)
	case errors.Is(err, identity.ErrBadLabel):
		return problem.With(problem.Schema, "a token needs a label of 1 to 200 characters")
	case errors.Is(err, identity.ErrGroupRequired):
		return problem.New(problem.GroupRequired)
	case errors.Is(err, identity.ErrAlreadyEnrolled):
		return problem.With(problem.Exists, "a second factor is already set")
	case errors.Is(err, identity.ErrNoEnrolment):
		return problem.With(problem.Schema, "no enrolment is waiting; start again")
	}
	return err
}

// bodyLimit is what a JSON request may hold.
const bodyLimit = 64 << 10

// decode reads the request's JSON body into v, refusing an unknown field.
func decode(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, bodyLimit)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return problem.New(problem.TooLarge)
		}
		return problem.Wrap(problem.InvalidJSON, err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return problem.With(problem.InvalidJSON, "the body holds more than one value")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func noContent(w http.ResponseWriter) { w.WriteHeader(http.StatusNoContent) }

// sessionCookie is the value of the session cookie.
func sessionCookie(r *http.Request) string {
	c, err := r.Cookie(identity.CookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
