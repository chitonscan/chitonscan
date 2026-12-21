package db

import (
	"crypto/sha256"
	"encoding/base64"
	"regexp"
	"strings"
	"testing"
)

func TestScramVerifierForm(t *testing.T) {
	salt := []byte("0123456789abcdef")
	v, err := ScramVerifier("p%a'ss\\w d", salt, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^SCRAM-SHA-256\$4096:[A-Za-z0-9+/]{22}==\$[A-Za-z0-9+/]{43}=:[A-Za-z0-9+/]{43}=$`).MatchString(v) {
		t.Fatalf("verifier %q is not in libpq's form", v)
	}
	if strings.Contains(v, "p%a'ss") {
		t.Error("the verifier holds the password")
	}
	other, _ := ScramVerifier("p%a'ss\\w d", salt, 4096)
	if other != v {
		t.Error("the same password and salt gave two verifiers")
	}
	if wrong, _ := ScramVerifier("another", salt, 4096); wrong == v {
		t.Error("two passwords gave the same verifier")
	}
	if salted, _ := ScramVerifier("p%a'ss\\w d", []byte("fedcba9876543210"), 4096); salted == v {
		t.Error("two salts gave the same verifier")
	}
	parts := strings.Split(strings.TrimPrefix(v, "SCRAM-SHA-256$4096:"), "$")
	keys := strings.Split(parts[1], ":")
	stored, _ := base64.StdEncoding.DecodeString(keys[0])
	if len(stored) != sha256.Size {
		t.Errorf("stored key is %d bytes", len(stored))
	}
}
