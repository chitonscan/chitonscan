package console

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// fakeProvider is an OpenID Connect provider that signs identity tokens, checks a client's PKCE verifier and secret, and can
// be made to send a token that is wrong in one way.
type fakeProvider struct {
	srv   *httptest.Server
	key   *rsa.PrivateKey
	other *rsa.PrivateKey

	mu        sync.Mutex
	challenge string
	nonce     string
	claims    map[string]any
	sign      *rsa.PrivateKey
	audience  string
	expires   time.Time
	tokenReq  url.Values
}

func newProvider(t *testing.T) *fakeProvider {
	t.Helper()
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	o, _ := rsa.GenerateKey(rand.Reader, 2048)
	p := &fakeProvider{key: k, other: o, sign: k, audience: "chitonscan-console", expires: time.Now().Add(time.Hour),
		claims: map[string]any{"email": "alice@example.com", "groups": []string{"chitonscan-approvers"}}}
	mux := http.NewServeMux()
	p.srv = httptest.NewTLSServer(mux)
	t.Cleanup(p.srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": p.srv.URL, "authorization_endpoint": p.srv.URL + "/auth", "token_endpoint": p.srv.URL + "/token",
			"jwks_uri": p.srv.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		p.mu.Lock()
		defer p.mu.Unlock()
		p.tokenReq = r.PostForm
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if r.PostForm.Get("code") != "good" || base64.RawURLEncoding.EncodeToString(sum[:]) != p.challenge {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: p.sign, KeyID: "k1"}}, (&jose.SignerOptions{}).WithType("JWT"))
		cl := map[string]any{}
		for k, v := range p.claims {
			cl[k] = v
		}
		cl["nonce"] = p.nonce
		raw, _ := jwt.Signed(signer).Claims(jwt.Claims{Issuer: p.srv.URL, Subject: "alice", Audience: jwt.Audience{p.audience}, Expiry: jwt.NewNumericDate(p.expires), IssuedAt: jwt.NewNumericDate(time.Now())}).Claims(cl).Serialize()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": raw})
	})
	return p
}

func (p *fakeProvider) identity(t *testing.T) *OIDC {
	t.Helper()
	secret := filepath.Join(t.TempDir(), "secret")
	_ = os.WriteFile(secret, []byte("client-secret\n"), 0o600)
	ctx := oidc.ClientContext(context.Background(), p.srv.Client())
	id, err := NewOIDC(ctx, config.Console{OIDCIssuer: p.srv.URL, OIDCClientID: "chitonscan-console", OIDCClientSecretFile: secret,
		OIDCRedirectURL: "https://console.example/auth/callback", ApproverClaim: "groups"})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// The sign-in is the authorisation-code flow with PKCE, and the identity token is checked: its signature, its issuer, its
// audience, its lifetime and the nonce that was sent.
func TestOIDCFlow(t *testing.T) {
	p := newProvider(t)
	id := p.identity(t)
	ctx := oidc.ClientContext(context.Background(), p.srv.Client())

	begin := func(reauth bool) (state, nonce, verifier string, q url.Values) {
		state, nonce, verifier = random(8), random(8), oauthVerifier()
		u, err := url.Parse(id.AuthURL(state, nonce, verifier, reauth))
		if err != nil {
			t.Fatal(err)
		}
		q = u.Query()
		p.mu.Lock()
		p.challenge, p.nonce = q.Get("code_challenge"), nonce
		p.mu.Unlock()
		return
	}

	_, nonce, verifier, q := begin(false)
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") != nonce ||
		q.Get("client_id") != "chitonscan-console" || q.Get("redirect_uri") != "https://console.example/auth/callback" || q.Get("prompt") != "" {
		t.Fatalf("the authorisation request: %v", q)
	}
	if sc := q.Get("scope"); sc != "openid profile email groups" {
		t.Fatalf("scope %q", sc)
	}
	claims, err := id.Exchange(ctx, "good", verifier, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if claims.String("email") != "alice@example.com" || !claims.Has("groups", "chitonscan-approvers") || claims.Has("groups", "other") {
		t.Fatalf("claims: %v", claims)
	}
	p.mu.Lock()
	if p.tokenReq.Get("code_verifier") != verifier || p.tokenReq.Get("redirect_uri") == "" {
		t.Fatalf("the token request: %v", p.tokenReq)
	}
	p.mu.Unlock()

	// A fresh sign-in is asked for with prompt and max_age.
	if _, _, _, q := begin(true); q.Get("prompt") != "login" || q.Get("max_age") != "0" {
		t.Fatalf("a fresh sign-in: %v", q)
	}

	// Each of these is refused.
	_, nonce, verifier, _ = begin(false)
	if _, err := id.Exchange(ctx, "good", "another-verifier", nonce); err == nil {
		t.Error("a code was exchanged with the wrong PKCE verifier")
	}
	if _, err := id.Exchange(ctx, "bad", verifier, nonce); err == nil {
		t.Error("a code the provider does not know was exchanged")
	}
	if _, err := id.Exchange(ctx, "good", verifier, "not-the-nonce"); err == nil {
		t.Error("a token with another nonce was accepted")
	}
	p.mu.Lock()
	p.sign = p.other
	p.mu.Unlock()
	if _, err := id.Exchange(ctx, "good", verifier, nonce); err == nil {
		t.Error("a token signed with another key was accepted")
	}
	p.mu.Lock()
	p.sign, p.audience = p.key, "someone-else"
	p.mu.Unlock()
	if _, err := id.Exchange(ctx, "good", verifier, nonce); err == nil {
		t.Error("a token for another client was accepted")
	}
	p.mu.Lock()
	p.audience, p.expires = "chitonscan-console", time.Now().Add(-time.Hour)
	p.mu.Unlock()
	if _, err := id.Exchange(ctx, "good", verifier, nonce); err == nil {
		t.Error("an expired token was accepted")
	}
}

func TestClaims(t *testing.T) {
	c := Claims{"groups": []any{"a", "b"}, "role": "admin", "n": 3.0}
	for _, tc := range []struct {
		name, value string
		want        bool
	}{{"groups", "a", true}, {"groups", "c", false}, {"role", "admin", true}, {"role", "other", false}, {"n", "3", false}, {"missing", "x", false}} {
		if got := c.Has(tc.name, tc.value); got != tc.want {
			t.Errorf("Has(%q, %q) = %v", tc.name, tc.value, got)
		}
	}
	if c.String("role") != "admin" || c.String("groups") != "" || c.String("n") != "" {
		t.Error("String")
	}
}
