//go:build integration

package identity

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc/oidctest"
)

// fakeIDP is an OpenID provider the test controls. go-oidc's oidctest serves its discovery document and keys and
// signs ID tokens; this adds the authorization endpoint's work (the test plays the browser), /token and /userinfo,
// with the failures a real provider gives.
type fakeIDP struct {
	t        *testing.T
	srv      *httptest.Server
	key      *rsa.PrivateKey
	disc     *oidctest.Server
	clientID string
	secret   string

	mu sync.Mutex
	// What the provider says about the user it signs in next, and from then on in /userinfo.
	sub, username, name, email string
	groups                     any
	groupsSet                  bool
	// Behaviour.
	noRefresh    bool     // no refresh token is issued
	rotate       bool     // a refresh returns a new refresh token and ends the old one
	invalidGrant bool     // a refresh answers invalid_grant
	refreshFails int      // a refresh answers this HTTP status
	scopes       []string // scopes_supported in the discovery document; none leaves the key out
	badNonce     bool     // the ID token carries another nonce
	badAudience  bool     // the ID token is for another client
	userinfoSub  string   // /userinfo answers this subject instead of the user's
	// What it has issued.
	codes         map[string]codeGrant
	refreshTokens map[string]string // refresh token → subject
	accessTokens  map[string]string // access token → subject
	refreshCalls  int
	seq           int
	lastScope     string
}

type codeGrant struct{ challenge, nonce, sub string }

func newFakeIDP(t *testing.T) *fakeIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeIDP{t: t, key: key, clientID: "chitonscan", secret: "test-secret", sub: uniq("sub"), username: "alice",
		name: "Alice A", email: "alice@example.org", codes: map[string]codeGrant{}, refreshTokens: map[string]string{},
		accessTokens: map[string]string{}}
	p.disc = &oidctest.Server{PublicKeys: []oidctest.PublicKey{{PublicKey: &key.PublicKey, KeyID: "k1", Algorithm: "RS256"}}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("/token", p.token)
	mux.HandleFunc("/userinfo", p.userinfo)
	mux.Handle("/", p.disc)
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	p.disc.SetIssuer(p.srv.URL)
	return p
}

// discovery is oidctest's document with the userinfo endpoint added, which it does not serve.
func (p *fakeIDP) discovery(w http.ResponseWriter, r *http.Request) {
	rec := httptest.NewRecorder()
	p.disc.ServeHTTP(rec, r)
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	doc["userinfo_endpoint"] = p.srv.URL + "/userinfo"
	p.mu.Lock()
	if len(p.scopes) > 0 {
		doc["scopes_supported"] = p.scopes
	}
	p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(doc)
}

// authorize plays the browser at the authorization endpoint: it takes the redirect the service sent and returns the
// code and state the browser would bring back.
func (p *fakeIDP) authorize(location string) (code, state string) {
	p.t.Helper()
	u, err := url.Parse(location)
	if err != nil {
		p.t.Fatal(err)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" ||
		q.Get("state") == "" || q.Get("client_id") != p.clientID || q.Get("response_type") != "code" {
		p.t.Fatalf("the authorization request is missing a protection: %v", q)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seq++
	code = fmt.Sprintf("code-%d", p.seq)
	p.codes[code] = codeGrant{challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), sub: p.sub}
	p.lastScope = q.Get("scope")
	return code, q.Get("state")
}

func (p *fakeIDP) clientOK(r *http.Request) bool {
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	return id == p.clientID && secret == p.secret
}

func jsonReply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (p *fakeIDP) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.clientOK(r) {
		jsonReply(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	p.seq++
	access := fmt.Sprintf("access-%d", p.seq)
	resp := map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 3600}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		grant, ok := p.codes[r.PostForm.Get("code")]
		delete(p.codes, r.PostForm.Get("code"))
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != grant.challenge {
			jsonReply(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		p.accessTokens[access] = grant.sub
		nonce, aud := grant.nonce, p.clientID
		if p.badNonce {
			nonce = "another-nonce"
		}
		if p.badAudience {
			aud = "another-client"
		}
		now := time.Now()
		claims, _ := json.Marshal(map[string]any{"iss": p.srv.URL, "sub": grant.sub, "aud": aud, "nonce": nonce,
			"iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
		resp["id_token"] = oidctest.SignIDToken(p.key, "k1", "RS256", string(claims))
		if !p.noRefresh {
			rt := fmt.Sprintf("refresh-%d", p.seq)
			p.refreshTokens[rt] = grant.sub
			resp["refresh_token"] = rt
		}
	case "refresh_token":
		p.refreshCalls++
		rt := r.PostForm.Get("refresh_token")
		sub, ok := p.refreshTokens[rt]
		switch {
		case p.refreshFails != 0:
			http.Error(w, "the provider is having a bad day", p.refreshFails)
			return
		case p.invalidGrant || !ok:
			jsonReply(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		p.accessTokens[access] = sub
		if p.rotate {
			delete(p.refreshTokens, rt)
			next := fmt.Sprintf("refresh-%d", p.seq)
			p.refreshTokens[next] = sub
			resp["refresh_token"] = next
		}
	default:
		jsonReply(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	jsonReply(w, http.StatusOK, resp)
}

func (p *fakeIDP) userinfo(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var access string
	_, _ = fmt.Sscanf(r.Header.Get("Authorization"), "Bearer %s", &access)
	sub, ok := p.accessTokens[access]
	if !ok {
		http.Error(w, "bad token", http.StatusUnauthorized)
		return
	}
	if p.userinfoSub != "" {
		sub = p.userinfoSub
	}
	out := map[string]any{"sub": sub, "preferred_username": p.username, "name": p.name, "email": p.email}
	if p.groupsSet {
		out["groups"] = p.groups
	}
	jsonReply(w, http.StatusOK, out)
}

// set changes what the provider says; the lock keeps it apart from a request in flight.
func (p *fakeIDP) set(f func(p *fakeIDP)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f(p)
}

func (p *fakeIDP) refreshes() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.refreshCalls
}

// refreshTokenOf is the user's current refresh token at the provider.
func (p *fakeIDP) refreshTokenOf(sub string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	for rt, s := range p.refreshTokens {
		if s == sub {
			return rt
		}
	}
	return ""
}
