package identity

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/oauth2"

	"github.com/chitonscan/chitonscan/internal/audit"
	"github.com/chitonscan/chitonscan/internal/config"
)

// Failures of an OIDC sign-in. Each is a refusal; the callback answers none of them with a reason.
var (
	// ErrOIDCOff is a sign-in attempted when the deployment has no oidc.issuer.
	ErrOIDCOff = errors.New("identity: OIDC is not configured")
	// ErrNoRefreshToken is a provider that issued no refresh token: it must allow offline_access for the client.
	ErrNoRefreshToken = errors.New("identity: the provider issued no refresh token")
	// ErrUsernameTaken is a new OIDC user whose label is already another user's.
	ErrUsernameTaken = errors.New("identity: the username is already another user's")
)

const (
	cookieState    = "__Host-chiton_oidc_state"
	cookieNonce    = "__Host-chiton_oidc_nonce"
	cookieVerifier = "__Host-chiton_oidc_verifier"
	flowTTL        = 10 * time.Minute
)

// providerCache holds the discovered provider, which is found on first use and then kept: the provider's address
// does not change while the pod runs, and a provider that is down at start does not stop the pod.
type providerCache struct {
	mu sync.Mutex
	p  *oidc.Provider
}

func (s *Service) oidcOn() bool { return s.dep != nil && s.dep.OIDC.Issuer != "" }

func (s *Service) provider(ctx context.Context) (*oidc.Provider, error) {
	s.prov.mu.Lock()
	defer s.prov.mu.Unlock()
	if s.prov.p != nil {
		return s.prov.p, nil
	}
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, s.http), s.dep.OIDC.Issuer)
	if err != nil {
		return nil, fmt.Errorf("identity: OIDC discovery: %w", err)
	}
	s.prov.p = p
	return p, nil
}

// oauthConfig is the client's configuration at the provider. The secret is read from its file each time, so a
// changed Secret is used without a restart; with no file the client is public and PKCE protects the code.
func (s *Service) oauthConfig(p *oidc.Provider) (*oauth2.Config, error) {
	d := s.dep
	secret := ""
	if d.OIDC.ClientSecretFile != "" {
		b, err := os.ReadFile(d.OIDC.ClientSecretFile)
		if err != nil {
			return nil, fmt.Errorf("identity: reading oidc.client_secret_file: %w", errors.Unwrap(err))
		}
		secret = strings.TrimSpace(string(b))
	}
	scopes := []string{oidc.ScopeOpenID, "profile", "email", oidc.ScopeOfflineAccess}
	if s.asksGroups(p) {
		scopes = append(scopes, "groups")
	}
	return &oauth2.Config{
		ClientID:     d.OIDC.ClientID,
		ClientSecret: secret,
		Endpoint:     p.Endpoint(),
		RedirectURL:  strings.TrimRight(d.Web.PublicURL, "/") + "/auth/oidc/callback",
		Scopes:       scopes,
	}, nil
}

// asksGroups is whether the sign-in asks the provider for the groups scope: oidc.groups_claim is set and the provider
// lists the scope. Then the provider answers for the user's groups, and a claim it leaves out means there are none.
func (s *Service) asksGroups(p *oidc.Provider) bool {
	return s.dep.OIDC.GroupsClaim != "" && offersScope(p, "groups")
}

// offersScope is whether the provider's discovery document lists the scope. A scope is asked for only when it does,
// since some providers refuse a scope they do not know and would fail every sign-in.
func offersScope(p *oidc.Provider, scope string) bool {
	var doc struct {
		Scopes []string `json:"scopes_supported"`
	}
	return p.Claims(&doc) == nil && slices.Contains(doc.Scopes, scope)
}

func flowCookie(name, value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode}
}

// SessionCookie is the cookie that carries a session just made.
func SessionCookie(sess Session) *http.Cookie {
	return &http.Cookie{Name: CookieName, Value: sess.Cookie, Path: "/", Expires: sess.ExpiresAt, Secure: true,
		HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

// OIDCStart sends the browser to the provider (/auth/oidc/login), with state, nonce and a PKCE verifier kept in
// short-lived cookies.
func (s *Service) OIDCStart(w http.ResponseWriter, r *http.Request) {
	if !s.oidcOn() {
		http.NotFound(w, r)
		return
	}
	prov, err := s.provider(r.Context())
	var cfg *oauth2.Config
	if err == nil {
		cfg, err = s.oauthConfig(prov)
	}
	if err != nil {
		s.log.Error("OIDC sign-in cannot start", "error", err)
		http.Error(w, "sign-in is unavailable", http.StatusServiceUnavailable)
		return
	}
	state, err1 := randomText(24)
	nonce, err2 := randomText(24)
	if err := errors.Join(err1, err2); err != nil {
		http.Error(w, "sign-in is unavailable", http.StatusInternalServerError)
		return
	}
	verifier := oauth2.GenerateVerifier()
	for name, v := range map[string]string{cookieState: state, cookieNonce: nonce, cookieVerifier: verifier} {
		http.SetCookie(w, flowCookie(name, v, int(flowTTL.Seconds())))
	}
	http.Redirect(w, r, cfg.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce)),
		http.StatusFound)
}

// OIDCCallback finishes the sign-in (/auth/oidc/callback): it checks state, exchanges the code, verifies the ID token,
// makes or updates the user, and starts a session. Whatever fails, the browser is told only that the sign-in did not
// work; the log says why.
func (s *Service) OIDCCallback(w http.ResponseWriter, r *http.Request) {
	if !s.oidcOn() {
		http.NotFound(w, r)
		return
	}
	var state, nonce, verifier string
	for name, dst := range map[string]*string{cookieState: &state, cookieNonce: &nonce, cookieVerifier: &verifier} {
		if c, err := r.Cookie(name); err == nil {
			*dst = c.Value
		}
		http.SetCookie(w, flowCookie(name, "", -1))
	}
	q := r.URL.Query()
	switch {
	case state == "" || nonce == "" || verifier == "" ||
		subtle.ConstantTimeCompare([]byte(state), []byte(q.Get("state"))) != 1:
		http.Error(w, "the sign-in did not start here; try again", http.StatusBadRequest)
		return
	case q.Get("error") != "":
		s.log.Warn("OIDC provider refused the sign-in", "error", q.Get("error"))
		http.Error(w, "the sign-in was refused", http.StatusForbidden)
		return
	case q.Get("code") == "":
		http.Error(w, "the sign-in did not complete", http.StatusBadRequest)
		return
	}
	sess, err := s.oidcSignIn(r.Context(), q.Get("code"), nonce, verifier)
	switch {
	case errors.Is(err, ErrUnavailable):
		s.log.Error("OIDC sign-in failed: a dependency is down", "error", err)
		http.Error(w, "sign-in is unavailable", http.StatusServiceUnavailable)
		return
	case err != nil:
		s.log.Warn("OIDC sign-in refused", "error", err)
		http.Error(w, "the sign-in was refused", http.StatusForbidden)
		return
	}
	http.SetCookie(w, SessionCookie(sess))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// profile is what a sign-in or a refresh learns about a user at the provider.
type profile struct {
	Subject  string
	Username string // preferred_username
	Name     string
	Email    string
	Groups   []string
	// HasGroups is true when the claim is there and well formed. A missing, null or malformed claim changes nothing.
	HasGroups bool
}

func (s *Service) oidcSignIn(ctx context.Context, code, nonce, verifier string) (Session, error) {
	ctx = oidc.ClientContext(ctx, s.http)
	prov, err := s.provider(ctx)
	if err != nil {
		return Session{}, unavailable(err)
	}
	cfg, err := s.oauthConfig(prov)
	if err != nil {
		return Session{}, unavailable(err)
	}
	tok, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return Session{}, fmt.Errorf("code exchange: %w", err)
	}
	if tok.RefreshToken == "" {
		return Session{}, ErrNoRefreshToken
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return Session{}, errors.New("the provider returned no ID token")
	}
	idt, err := prov.Verifier(&oidc.Config{ClientID: cfg.ClientID}).Verify(ctx, raw)
	if err != nil {
		return Session{}, fmt.Errorf("ID token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(nonce)) != 1 {
		return Session{}, errors.New("ID token: nonce does not match")
	}
	p, err := s.userinfo(ctx, prov, tok, idt)
	if err != nil {
		return Session{}, err
	}
	return s.oidcUser(ctx, p, tok.RefreshToken)
}

// userinfo reads the user's profile and groups from the provider's userinfo endpoint. The ID token's claims fill what
// userinfo leaves out, and its subject must be the one userinfo gives.
func (s *Service) userinfo(ctx context.Context, prov *oidc.Provider, tok *oauth2.Token,
	idt *oidc.IDToken) (profile, error) {
	ui, err := prov.UserInfo(ctx, oauth2.StaticTokenSource(tok))
	if err != nil {
		return profile{}, fmt.Errorf("userinfo: %w", err)
	}
	if idt != nil && ui.Subject != idt.Subject {
		return profile{}, errors.New("userinfo: its subject is not the ID token's")
	}
	claims := map[string]any{}
	if idt != nil {
		_ = idt.Claims(&claims)
	}
	var fromInfo map[string]any
	if err := ui.Claims(&fromInfo); err != nil {
		return profile{}, fmt.Errorf("userinfo: %w", err)
	}
	for k, v := range fromInfo {
		claims[k] = v
	}
	str := func(k string) string { v, _ := claims[k].(string); return strings.TrimSpace(v) }
	p := profile{Subject: ui.Subject, Username: str("preferred_username"), Name: str("name"), Email: str("email")}
	if p.Subject == "" {
		return profile{}, errors.New("userinfo: no subject")
	}
	p.Groups, p.HasGroups = s.groupsOf(fromInfo, s.asksGroups(prov))
	return p, nil
}

// groupsOf reads oidc.groups_claim from userinfo. A string is a list of one; an array of strings, including an empty
// one, is authoritative. When the groups scope was asked for, a claim that is missing or null means the user has no
// groups, as with providers that leave out an empty one. Without the scope a missing claim is no answer, as is
// anything that is not a string or an array of strings, so that a provider that leaves the claim out when there are
// too many groups, or a fault at the provider, does not wipe anyone's access.
func (s *Service) groupsOf(claims map[string]any, asked bool) ([]string, bool) {
	name := s.dep.OIDC.GroupsClaim
	if name == "" {
		return nil, false
	}
	v, ok := claims[name]
	if (!ok || v == nil) && asked {
		return nil, true
	}
	if !ok || v == nil {
		s.log.Warn("OIDC userinfo has no groups claim; memberships are left as they are", "claim", name)
		return nil, false
	}
	switch g := v.(type) {
	case string:
		return []string{g}, true
	case []any:
		out := make([]string, 0, len(g))
		for _, e := range g {
			str, ok := e.(string)
			if !ok {
				s.log.Warn("OIDC groups claim holds a value that is not a string; memberships are left as they are",
					"claim", name)
				return nil, false
			}
			out = append(out, str)
		}
		return out, true
	}
	s.log.Warn("OIDC groups claim is neither a string nor an array; memberships are left as they are", "claim", name)
	return nil, false
}

// label is a new OIDC user's username: only a label, fixed at first sign-in. The account is always found by issuer and
// subject.
func (s *Service) label(p profile) string {
	name := p.Username
	if name == "" {
		name = p.Subject
	}
	host := s.dep.OIDC.Issuer
	if u, err := url.Parse(host); err == nil && u.Host != "" {
		host = u.Host
	}
	return name + "@" + host
}

// oidcUser creates or updates the user in one transaction, with the user row locked: it stores the refresh token,
// applies the groups, writes the audit rows and makes the session.
func (s *Service) oidcUser(ctx context.Context, p profile, refresh string) (Session, error) {
	enc, err := s.crypt.Encrypt([]byte(refresh))
	if err != nil {
		return Session{}, fmt.Errorf("identity: encrypting the refresh token: %w", err)
	}
	// Two first sign-ins of one user at once: the loser finds the row the winner made.
	for range 2 {
		sess, err := s.oidcUserOnce(ctx, p, enc)
		if !errors.Is(err, errRaced) {
			return sess, err
		}
	}
	return Session{}, unavailable(errors.New("two sign-ins of one user kept colliding"))
}

var errRaced = errors.New("identity: raced")

func (s *Service) oidcUserOnce(ctx context.Context, p profile, enc []byte) (_ Session, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Session{}, unavailable(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	issuer := s.dep.OIDC.Issuer

	var id string
	var disabled bool
	err = tx.QueryRow(ctx, `SELECT id, disabled_at IS NOT NULL FROM users
		WHERE oidc_issuer = $1 AND oidc_subject = $2 FOR UPDATE`, issuer, p.Subject).Scan(&id, &disabled)
	switch {
	case err == nil:
		if disabled {
			return Session{}, ErrInvalidCredentials
		}
		// Only the display name and the email follow the provider; the username stays as it was.
		if _, err := tx.Exec(ctx, `UPDATE users SET display_name = COALESCE(NULLIF($2, ''), display_name),
			email = COALESCE(NULLIF($3, ''), email) WHERE id = $1`, id, p.Name, p.Email); err != nil {
			return Session{}, unavailable(err)
		}
	case pgNoRows(err):
		label := s.label(p)
		display := p.Name
		if display == "" {
			display = label
		}
		err = tx.QueryRow(ctx, `INSERT INTO users (id, username, display_name, email, oidc_issuer, oidc_subject)
			VALUES (gen_random_uuid(), $1, $2, NULLIF($3, ''), $4, $5) RETURNING id`,
			label, display, p.Email, issuer, p.Subject).Scan(&id)
		var pg *pgconn.PgError
		switch {
		case errors.As(err, &pg) && pg.Code == "23505" && strings.Contains(pg.ConstraintName, "username"):
			return Session{}, fmt.Errorf("%w: %q", ErrUsernameTaken, label)
		case errors.As(err, &pg) && pg.Code == "23505":
			return Session{}, errRaced
		case err != nil:
			return Session{}, unavailable(err)
		}
		if err := audit.Write(ctx, tx, audit.Entry{ActorName: "oidc", Action: audit.UserCreate, Target: "user:" + id,
			Detail: map[string]any{"oidc": true}}); err != nil {
			return Session{}, unavailable(err)
		}
	default:
		return Session{}, unavailable(err)
	}

	if _, err := s.applyGroups(ctx, tx, id, p.Groups, p.HasGroups); err != nil {
		return Session{}, err
	}
	if err := s.applyAdminFlags(ctx, tx, id, p.Groups, p.HasGroups); err != nil {
		return Session{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO oidc_grants (user_id, refresh, due_at) VALUES ($1, $2, $3)
		ON CONFLICT (user_id) DO UPDATE SET refresh = EXCLUDED.refresh, due_at = EXCLUDED.due_at`,
		id, enc, s.now().Add(config.OIDCRefresh)); err != nil {
		return Session{}, unavailable(err)
	}
	// The provider handles the second factor of its users.
	cookie, expires, err := s.newSession(ctx, tx, id, true)
	if err != nil {
		return Session{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Session{}, unavailable(err)
	}
	return Session{Cookie: cookie, ExpiresAt: expires}, nil
}

type held struct{ permission, source string }

// applyGroups sets the user's memberships in the groups of the map from the groups the provider gave, as the system
// design describes. Every change has its audit row, and one that changes nothing writes none. narrowed is whether the
// user lost a membership or has a lower permission in one.
func (s *Service) applyGroups(ctx context.Context, tx pgx.Tx, userID string, groups []string,
	has bool) (narrowed bool, err error) {
	mapping := s.cfg().GroupMap
	if !has || len(mapping) == 0 {
		return false, nil
	}
	ranks, err := readRanks(ctx, tx)
	if err != nil {
		return false, err
	}
	var mapped []string
	for _, m := range mapping {
		mapped = append(mapped, m.GroupID)
	}
	live, err := idsOf(ctx, tx, `SELECT id FROM groups WHERE id = ANY($1) AND deleted_at IS NULL`, mapped)
	if err != nil {
		return false, err
	}
	want := map[string]string{} // group id → permission, the highest rank where several claim values give a group
	for _, m := range mapping {
		rank, known := ranks[m.Permission]
		if !known || !slices.Contains(groups, m.ClaimValue) || !slices.Contains(live, m.GroupID) {
			continue
		}
		if cur, ok := want[m.GroupID]; !ok || rank > ranks[cur] {
			want[m.GroupID] = m.Permission
		}
	}
	have := map[string]held{}
	rows, err := tx.Query(ctx, `SELECT group_id, permission, source FROM memberships
		WHERE user_id = $1 AND group_id = ANY($2)`, userID, mapped)
	if err != nil {
		return false, unavailable(err)
	}
	for rows.Next() {
		var g string
		var h held
		if err := rows.Scan(&g, &h.permission, &h.source); err != nil {
			rows.Close()
			return false, unavailable(err)
		}
		have[g] = h
	}
	if err := rows.Err(); err != nil {
		return false, unavailable(err)
	}
	now := s.now()
	for _, g := range slices.Sorted(maps.Keys(want)) {
		perm, cur := want[g], have[g]
		if cur.source != "" && cur.permission != perm && ranks[perm] < ranks[cur.permission] {
			narrowed = true
		}
		if cur.source == "oidc" && cur.permission == perm {
			if _, err := tx.Exec(ctx, `UPDATE memberships SET synced_at = $3 WHERE user_id = $1 AND group_id = $2`,
				userID, g, now); err != nil {
				return false, unavailable(err)
			}
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO memberships (user_id, group_id, permission, source, synced_at)
			VALUES ($1, $2, $3, 'oidc', $4) ON CONFLICT (user_id, group_id)
			DO UPDATE SET permission = EXCLUDED.permission, source = 'oidc', synced_at = EXCLUDED.synced_at`,
			userID, g, perm, now); err != nil {
			return false, unavailable(err)
		}
		detail := map[string]any{"group": g, "permission": perm}
		if cur.source != "" {
			detail["was"] = map[string]string{"permission": cur.permission, "source": cur.source}
		}
		if err := audit.Write(ctx, tx, audit.Entry{ActorName: "oidc", Action: audit.MembershipSet,
			Target: "user:" + userID, Detail: detail}); err != nil {
			return false, unavailable(err)
		}
	}
	for _, g := range slices.Sorted(maps.Keys(have)) {
		cur := have[g]
		if _, kept := want[g]; kept || cur.source != "oidc" {
			continue // a local row in a mapped group is the administrator's, until the provider gives the group
		}
		if _, err := tx.Exec(ctx, `DELETE FROM memberships WHERE user_id = $1 AND group_id = $2`, userID, g); err != nil {
			return false, unavailable(err)
		}
		narrowed = true
		if err := audit.Write(ctx, tx, audit.Entry{ActorName: "oidc", Action: audit.MembershipRemove,
			Target: "user:" + userID, Detail: map[string]any{"group": g, "permission": cur.permission}}); err != nil {
			return false, unavailable(err)
		}
	}
	return narrowed, nil
}

func readRanks(ctx context.Context, tx pgx.Tx) (map[string]int, error) {
	rows, err := tx.Query(ctx, `SELECT name, rank FROM permission_levels`)
	if err != nil {
		return nil, unavailable(err)
	}
	out := map[string]int{}
	for rows.Next() {
		var n string
		var r int
		if err := rows.Scan(&n, &r); err != nil {
			rows.Close()
			return nil, unavailable(err)
		}
		out[n] = r
	}
	return out, unavailable(rows.Err())
}

func idsOf(ctx context.Context, tx pgx.Tx, query string, args ...any) ([]string, error) {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, unavailable(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	return ids, unavailable(err)
}
