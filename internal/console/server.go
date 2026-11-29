package console

import (
	"context"
	"crypto/subtle"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/obs"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/console.css
var stylesheet []byte

// RiskVersion is the version of the risk statement that an approver accepts. A record carries it in ack, and a worker
// ignores a record with none.
const RiskVersion = "v1"

// RiskStatement is the fixed text of version v1, with the values filled in.
func RiskStatement(consumer string, days int, ref string) string {
	return fmt.Sprintf("This archive is password-protected. It will be passed on without being inspected, and it may contain malware that ChitonScan cannot detect. "+
		"I accept that risk, on my own account, for consumer %s, for %d days, under reference %s.", consumer, days, ref)
}

// Routes are the console's routes, as the mux and the API document (api/openapi.yaml) name them.
var Routes = []string{
	"GET /{$}", "GET /static/console.css",
	"GET /auth/login", "GET /auth/callback", "POST /auth/logout",
	"GET /rejected", "GET /rejected/{scope}/{sha}",
	"GET /exceptions", "POST /exceptions", "GET /exceptions/revoke", "POST /exceptions/revoke",
	"GET /audit",
}

// Deps is what the console needs.
type Deps struct {
	Cfg      config.Console
	Store    Store
	Identity Identity
	// SessionKey signs the cookies: at least 32 bytes.
	SessionKey []byte
	Log        *slog.Logger
	Now        func() time.Time
}

// Server is the console's web interface and the API behind it.
type Server struct {
	Deps
	sign signer
	tpl  *template.Template

	idpReady    atomic.Bool
	valkeyAt    atomic.Int64 // Unix nanoseconds of the last answered ping
	stopping    atomic.Bool
	ready       atomic.Bool
	listRejects int
}

// New prepares the console.
func New(d Deps) (*Server, error) {
	if len(d.SessionKey) < 32 {
		return nil, errors.New("console: the session key is shorter than 32 bytes")
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	tpl, err := template.New("").Funcs(template.FuncMap{
		"ts": func(t time.Time) string {
			if t.IsZero() {
				return ""
			}
			return t.UTC().Format("2006-01-02 15:04 UTC")
		},
		"path": url.PathEscape,
	}).ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	s := &Server{Deps: d, sign: signer{key: d.SessionKey}, tpl: tpl, listRejects: 500}
	s.idpReady.Store(d.Identity != nil)
	return s, nil
}

// Register adds the console's routes to mux, and its readiness to h: ready only while Valkey answered a ping in the
// last 5 seconds and the identity provider's configuration is loaded, and not while stopping.
func (s *Server) Register(mux *http.ServeMux, h *obs.Health) {
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/rejected", http.StatusSeeOther) })
	mux.HandleFunc("GET /static/console.css", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		_, _ = w.Write(stylesheet)
	})
	mux.HandleFunc("GET /auth/login", s.login)
	mux.HandleFunc("GET /auth/callback", s.callback)
	mux.HandleFunc("POST /auth/logout", s.authed(s.logout))
	mux.HandleFunc("GET /rejected", s.authed(s.rejected))
	mux.HandleFunc("GET /rejected/{scope}/{sha}", s.authed(s.review))
	mux.HandleFunc("GET /exceptions", s.authed(s.exceptions))
	mux.HandleFunc("POST /exceptions", s.authed(s.grant))
	mux.HandleFunc("GET /exceptions/revoke", s.authed(s.confirmRevoke))
	mux.HandleFunc("POST /exceptions/revoke", s.authed(s.revoke))
	mux.HandleFunc("GET /audit", s.authed(s.audit))
	h.Ready(obs.Check{Name: "console", Fn: s.Ready})
}

// Ready implements the console's readiness.
func (s *Server) Ready() error {
	switch {
	case s.stopping.Load():
		return errors.New("stopping")
	case !s.idpReady.Load():
		return errors.New("the identity provider's configuration is not loaded")
	case time.Since(time.Unix(0, s.valkeyAt.Load())) > 5*time.Second:
		return errors.New("valkey is not answering")
	}
	return nil
}

// Stop makes the console report not ready.
func (s *Server) Stop() { s.stopping.Store(true) }

// Ping checks Valkey once.
func (s *Server) Ping(ctx context.Context) {
	if err := s.Store.Ping(ctx); err == nil {
		s.valkeyAt.Store(time.Now().UnixNano())
	}
}

// Run pings Valkey every 2 seconds until ctx ends.
func (s *Server) Run(ctx context.Context) {
	s.Ping(ctx)
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Ping(ctx)
		}
	}
}

// Handler wraps a mux with what every response and every state-changing request needs: headers that keep the pages from
// being framed or sniffed or cached, and the standard library's protection against cross-site requests.
func (s *Server) Handler(mux http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		cop.Handler(mux).ServeHTTP(w, r)
	})
}

// --- sign-in -------------------------------------------------------------------------------------------------------

// safeNext keeps a redirect on this site: a path, and not a protocol-relative address.
func safeNext(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.Contains(next, "\\") || strings.ContainsAny(next, "\r\n") {
		return "/rejected"
	}
	return next
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	l := login{State: random(24), Nonce: random(24), Verifier: oauthVerifier(), Next: safeNext(r.URL.Query().Get("next")), Expires: s.Now().Add(10 * time.Minute).Unix()}
	v, err := s.sign.seal(l)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	setCookie(w, loginCookie, v, "/auth/callback", 10*time.Minute, true)
	http.Redirect(w, r, s.Identity.AuthURL(l.State, l.Nonce, l.Verifier, r.URL.Query().Get("reauth") == "1"), http.StatusSeeOther)
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(loginCookie)
	var l login
	if err != nil || s.sign.open(c.Value, &l) != nil || s.Now().Unix() > l.Expires {
		s.page(w, r, http.StatusBadRequest, "error", map[string]any{"Message": "The sign-in was not started here, or took too long. Start again."})
		return
	}
	clearCookie(w, loginCookie, "/auth/callback")
	if subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("state")), []byte(l.State)) != 1 {
		s.page(w, r, http.StatusBadRequest, "error", map[string]any{"Message": "The sign-in's state does not match. Start again."})
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		s.page(w, r, http.StatusForbidden, "error", map[string]any{"Message": "The identity provider refused the sign-in."})
		return
	}
	claims, err := s.Identity.Exchange(r.Context(), r.URL.Query().Get("code"), l.Verifier, l.Nonce)
	if err != nil {
		s.Log.Warn("console sign-in failed", "event", "console.signin_failed")
		s.page(w, r, http.StatusUnauthorized, "error", map[string]any{"Message": "The sign-in could not be completed."})
		return
	}
	name := claims.String(s.Cfg.ApproverNameClaim)
	if !claims.Has(s.Cfg.ApproverClaim, s.Cfg.ApproverValue) || name == "" {
		s.Log.Warn("console sign-in refused: not an approver", "event", "console.not_approver")
		s.page(w, r, http.StatusForbidden, "error", map[string]any{"Message": "You are not an approver."})
		return
	}
	now := s.Now()
	v, _ := s.sign.seal(session{Name: name, Expires: now.Add(s.Cfg.Session).Unix(), Auth: now.Unix(), CSRF: random(24)})
	setCookie(w, sessionCookie, v, "/", s.Cfg.Session, false)
	http.Redirect(w, r, safeNext(l.Next), http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, _ session) {
	clearCookie(w, sessionCookie, "/")
	http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
}

// authed runs a handler for a person with a valid session, and sends anyone else to sign in.
func (s *Server) authed(h func(http.ResponseWriter, *http.Request, session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		var sess session
		if err != nil || s.sign.open(c.Value, &sess) != nil || s.Now().Unix() > sess.Expires {
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/auth/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
				return
			}
			http.Error(w, "sign in again", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost {
			// Every request that changes anything carries the session's token against cross-site forgery.
			if err := r.ParseForm(); err != nil || subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(sess.CSRF)) != 1 {
				s.page(w, r, http.StatusForbidden, "error", map[string]any{"Message": "The request did not carry this session's token. Go back and try again."})
				return
			}
		}
		h(w, r, sess)
	}
}

// fresh reports whether the sign-in is recent enough for a grant or a revocation.
func (s *Server) fresh(sess session) bool {
	return s.Now().Sub(time.Unix(sess.Auth, 0)) <= s.Cfg.FreshAuth
}

// --- pages ---------------------------------------------------------------------------------------------------------

func (s *Server) page(w http.ResponseWriter, r *http.Request, status int, name string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	if c, err := r.Cookie(sessionCookie); err == nil {
		var sess session
		if s.sign.open(c.Value, &sess) == nil {
			data["Who"], data["CSRF"] = sess.Name, sess.CSRF
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.tpl.ExecuteTemplate(w, name+".html", data); err != nil {
		s.Log.Error("console page failed", "event", "console.page_failed", "page", name, "err", err.Error())
	}
}

func (s *Server) storeFailed(w http.ResponseWriter, r *http.Request, err error) {
	s.Log.Error("console store failed", "event", "console.store_failed", "err", err.Error())
	s.page(w, r, http.StatusServiceUnavailable, "error", map[string]any{"Message": "The store did not answer. Try again."})
}

func (s *Server) rejected(w http.ResponseWriter, r *http.Request, _ session) {
	rs, err := s.Store.Rejections(r.Context(), s.listRejects)
	if err != nil {
		s.storeFailed(w, r, err)
		return
	}
	ex, err := s.Store.Exceptions(r.Context())
	if err != nil {
		s.storeFailed(w, r, err)
		return
	}
	excepted := map[string]bool{}
	for _, e := range ex {
		excepted[e.Scope+":"+e.SHA256] = true
	}
	type row struct {
		Rejection
		Excepted bool
	}
	rows := make([]row, len(rs))
	for i, x := range rs {
		rows[i] = row{x, excepted[x.Scope+":"+x.SHA256]}
	}
	s.page(w, r, http.StatusOK, "rejected", map[string]any{"Rows": rows})
}

var (
	scopeRe = regexp.MustCompile(`^([a-z0-9-]{1,32}|api:[A-Za-z0-9._-]{1,64})$`)
	shaRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	refRe   = regexp.MustCompile(`^[A-Za-z0-9._:/#-]{1,128}$`)
)

func (s *Server) review(w http.ResponseWriter, r *http.Request, _ session) {
	scope, sha := r.PathValue("scope"), r.PathValue("sha")
	if !scopeRe.MatchString(scope) || !shaRe.MatchString(sha) {
		s.page(w, r, http.StatusNotFound, "error", map[string]any{"Message": "No such archive."})
		return
	}
	rej, ok, err := s.Store.Rejection(r.Context(), scope, sha)
	if err != nil {
		s.storeFailed(w, r, err)
		return
	}
	ex, _, err := s.Store.Exception(r.Context(), scope, sha)
	if err != nil {
		s.storeFailed(w, r, err)
		return
	}
	if !ok {
		rej = Rejection{Scope: scope, SHA256: sha}
	}
	s.page(w, r, http.StatusOK, "review", map[string]any{"R": rej, "Known": ok, "Exception": ex, "Excepted": ex.Ref != "", "MaxDays": s.Cfg.WaiverMaxDays, "Version": RiskVersion})
}

// grantForm is what an approver typed, checked.
type grantForm struct {
	Scope, SHA256, Ref, Reason string
	Days                       int
	Problems                   []string
}

func cleanText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' {
			return -1
		}
		return r
	}, strings.ReplaceAll(strings.TrimSpace(s), "\r\n", "\n"))
}

// parseGrant checks every field the server must check, whatever the browser did: the console is not the form.
func (s *Server) parseGrant(r *http.Request) grantForm {
	f := grantForm{Scope: r.PostFormValue("scope"), SHA256: r.PostFormValue("sha256"), Ref: strings.TrimSpace(r.PostFormValue("ref")), Reason: cleanText(r.PostFormValue("reason"))}
	if !scopeRe.MatchString(f.Scope) {
		f.Problems = append(f.Problems, "The consumer is not valid.")
	}
	if !shaRe.MatchString(f.SHA256) {
		f.Problems = append(f.Problems, "The digest is not valid.")
	}
	if !refRe.MatchString(f.Ref) {
		f.Problems = append(f.Problems, "The reference is required: up to 128 characters from A-Z a-z 0-9 . _ : / # -")
	}
	if n := len([]rune(f.Reason)); n < 1 || n > 500 {
		f.Problems = append(f.Problems, "The reason is required, and at most 500 characters.")
	}
	days, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("days")))
	if err != nil || days < 1 || days > s.Cfg.WaiverMaxDays {
		f.Problems = append(f.Problems, fmt.Sprintf("The number of days is required, from 1 to %d.", s.Cfg.WaiverMaxDays))
	} else {
		f.Days = days
	}
	return f
}

// grant is two steps. The first checks the fields and shows the risk statement with the consumer, the days and the
// reference filled in, and a box to tick. The second, with the box ticked, writes the exception and its audit entry
// together. The server checks it all again: nothing is taken on trust from the first.
func (s *Server) grant(w http.ResponseWriter, r *http.Request, sess session) {
	f := s.parseGrant(r)
	data := map[string]any{"F": f}
	if len(f.Problems) > 0 {
		s.back(w, r, f)
		return
	}
	if !s.fresh(sess) {
		// The sign-in is too old for this: sign in again, and fill the form in once more.
		http.Redirect(w, r, "/auth/login?reauth=1&next="+url.QueryEscape("/rejected/"+url.PathEscape(f.Scope)+"/"+f.SHA256), http.StatusSeeOther)
		return
	}
	data["Statement"], data["Version"] = RiskStatement(f.Scope, f.Days, f.Ref), RiskVersion
	if r.PostFormValue("accept") != RiskVersion {
		data["Unticked"] = r.PostFormValue("confirm") == "1"
		s.page(w, r, http.StatusOK, "confirm", data)
		return
	}
	e, err := s.Store.Grant(r.Context(), Grant{Scope: f.Scope, SHA256: f.SHA256, Ref: f.Ref, Reason: f.Reason, By: sess.Name, Days: f.Days})
	if err != nil {
		s.storeFailed(w, r, err)
		return
	}
	// Never the reason.
	s.Log.Warn("exception granted", "event", "waiver.granted", "consumer", e.Scope, "sha256", e.SHA256, "ref", e.Ref, "by", e.By, "days", f.Days)
	http.Redirect(w, r, "/exceptions", http.StatusSeeOther)
}

// back shows the review page again with what was wrong.
func (s *Server) back(w http.ResponseWriter, r *http.Request, f grantForm) {
	rej, ok, _ := s.Store.Rejection(r.Context(), f.Scope, f.SHA256)
	if !ok {
		rej = Rejection{Scope: f.Scope, SHA256: f.SHA256}
	}
	s.page(w, r, http.StatusBadRequest, "review", map[string]any{"R": rej, "Known": ok, "F": f, "Problems": f.Problems, "MaxDays": s.Cfg.WaiverMaxDays})
}

func (s *Server) exceptions(w http.ResponseWriter, r *http.Request, _ session) {
	ex, err := s.Store.Exceptions(r.Context())
	if err != nil {
		s.storeFailed(w, r, err)
		return
	}
	s.page(w, r, http.StatusOK, "exceptions", map[string]any{"Rows": ex, "Now": s.Now()})
}

func (s *Server) confirmRevoke(w http.ResponseWriter, r *http.Request, _ session) {
	scope, sha := r.URL.Query().Get("scope"), r.URL.Query().Get("sha")
	if !scopeRe.MatchString(scope) || !shaRe.MatchString(sha) {
		s.page(w, r, http.StatusNotFound, "error", map[string]any{"Message": "No such exception."})
		return
	}
	e, ok, err := s.Store.Exception(r.Context(), scope, sha)
	if err != nil {
		s.storeFailed(w, r, err)
		return
	}
	if !ok {
		s.page(w, r, http.StatusNotFound, "error", map[string]any{"Message": "There is no such exception."})
		return
	}
	s.page(w, r, http.StatusOK, "revoke", map[string]any{"E": e})
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request, sess session) {
	scope, sha := r.PostFormValue("scope"), r.PostFormValue("sha256")
	reason := cleanText(r.PostFormValue("reason"))
	if !scopeRe.MatchString(scope) || !shaRe.MatchString(sha) || len([]rune(reason)) > 500 {
		s.page(w, r, http.StatusBadRequest, "error", map[string]any{"Message": "The request is not valid."})
		return
	}
	if !s.fresh(sess) {
		http.Redirect(w, r, "/auth/login?reauth=1&next="+url.QueryEscape("/exceptions"), http.StatusSeeOther)
		return
	}
	done, err := s.Store.Revoke(r.Context(), scope, sha, sess.Name, reason)
	if err != nil {
		s.storeFailed(w, r, err)
		return
	}
	if done {
		s.Log.Warn("exception revoked", "event", "waiver.revoked", "consumer", scope, "sha256", sha, "by", sess.Name)
	}
	http.Redirect(w, r, "/exceptions", http.StatusSeeOther)
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request, _ session) {
	as, err := s.Store.Audit(r.Context(), 500)
	if err != nil {
		s.storeFailed(w, r, err)
		return
	}
	s.page(w, r, http.StatusOK, "audit", map[string]any{"Rows": as})
}
