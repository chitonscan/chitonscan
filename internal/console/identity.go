package console

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Claims are the claims of a verified identity token.
type Claims map[string]any

// String is a claim that is a string, "" if it is anything else.
func (c Claims) String(name string) string {
	s, _ := c[name].(string)
	return s
}

// Has reports whether a claim holds value: a claim that is a list of strings holds it if one of them is it, and a
// string claim holds it if it is it.
func (c Claims) Has(name, value string) bool {
	switch v := c[name].(type) {
	case string:
		return v == value
	case []any:
		for _, e := range v {
			if s, ok := e.(string); ok && s == value {
				return true
			}
		}
	}
	return false
}

// Identity is the identity provider, as the console uses it: the address to send a person to, and what comes back.
type Identity interface {
	// AuthURL is where to send the person: the authorisation-code flow with PKCE. reauth asks the provider for a fresh
	// sign-in rather than a session it already holds.
	AuthURL(state, nonce, verifier string, reauth bool) string
	// Exchange trades the code for a verified identity token and returns its claims. The token's nonce must be the one given.
	Exchange(ctx context.Context, code, verifier, nonce string) (Claims, error)
}

// OIDC is the Identity over an OpenID Connect provider, discovered from its issuer address.
type OIDC struct {
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
}

// NewOIDC discovers the provider's configuration, which needs the provider to answer, and reads the client's secret.
func NewOIDC(ctx context.Context, cfg config.Console) (*OIDC, error) {
	provider, err := oidc.NewProvider(ctx, cfg.OIDCIssuer)
	if err != nil {
		return nil, fmt.Errorf("identity provider: %w", err)
	}
	secret, err := os.ReadFile(cfg.OIDCClientSecretFile)
	if err != nil {
		return nil, err
	}
	scopes := []string{oidc.ScopeOpenID, "profile", "email"}
	if c := cfg.ApproverClaim; c != "" && c != "profile" && c != "email" {
		scopes = append(scopes, c) // the claim that names the groups is usually released by a scope of its name
	}
	return &OIDC{
		oauth: oauth2.Config{
			ClientID: cfg.OIDCClientID, ClientSecret: strings.TrimRight(string(secret), "\r\n"),
			Endpoint: provider.Endpoint(), RedirectURL: cfg.OIDCRedirectURL, Scopes: scopes,
		},
		verifier: provider.Verifier(&oidc.Config{ClientID: cfg.OIDCClientID}),
	}, nil
}

// AuthURL implements Identity.
func (o *OIDC) AuthURL(state, nonce, verifier string, reauth bool) string {
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce)}
	if reauth {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	}
	return o.oauth.AuthCodeURL(state, opts...)
}

// Exchange implements Identity.
func (o *OIDC) Exchange(ctx context.Context, code, verifier, nonce string) (Claims, error) {
	tok, err := o.oauth.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, err
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return nil, errors.New("the identity provider sent no identity token")
	}
	idt, err := o.verifier.Verify(ctx, raw)
	if err != nil {
		return nil, err
	}
	if idt.Nonce != nonce {
		return nil, errors.New("the identity token's nonce is not the one sent")
	}
	var c Claims
	if err := idt.Claims(&c); err != nil {
		return nil, err
	}
	return c, nil
}

// oauthVerifier makes the secret of one sign-in's PKCE challenge.
func oauthVerifier() string { return oauth2.GenerateVerifier() }
