// Package token makes and checks API tokens and webhook signing secrets. It does not look tokens up.
package token

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// Kind is a token's kind, its prefix.
type Kind string

// The kinds.
const (
	Personal Kind = "csp"
	Group    Kind = "csg"
)

// Token is a new API token.
type Token struct {
	Value string   // shown once: "<kind>_<64 hex>"
	Hash  [32]byte // SHA-256 of Value; stored in api_tokens.token_hash
	Ident string   // first 8 characters of the body; stored in api_tokens.ident
}

// New makes a token of kind from 32 random bytes.
func New(kind Kind) (Token, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return Token{}, fmt.Errorf("token: reading random bytes: %w", err)
	}
	body := hex.EncodeToString(b[:])
	value := string(kind) + "_" + body
	return Token{Value: value, Hash: sha256.Sum256([]byte(value)), Ident: body[:8]}, nil
}

// Parse checks the form only. ok is false for anything that is not "<csp|csg>_<64 lower-case hex>";
// the caller answers that as invalid_credentials without a lookup.
func Parse(s string) (kind Kind, hash [32]byte, ok bool) {
	if len(s) != 68 || s[3] != '_' {
		return "", hash, false
	}
	kind = Kind(s[:3])
	if kind != Personal && kind != Group {
		return "", hash, false
	}
	body := s[4:]
	b, err := hex.DecodeString(body)
	if err != nil || hex.EncodeToString(b) != body { // EncodeToString is lower case: one token, one spelling
		return "", hash, false
	}
	return kind, sha256.Sum256([]byte(s)), true
}

// NewWebhookSecret returns a Standard Webhooks signing secret: "whsec_" and the Base64 of 32 random bytes.
func NewWebhookSecret() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("token: reading random bytes: %w", err)
	}
	return "whsec_" + base64.StdEncoding.EncodeToString(b[:]), nil
}
