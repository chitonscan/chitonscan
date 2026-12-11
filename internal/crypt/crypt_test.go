package crypt

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func key(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

func keyFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func write(t *testing.T, p, content string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRoundTrip(t *testing.T) {
	c := New(keyFile(t, "1:"+key(1)+"\n"))
	for _, plain := range [][]byte{{}, []byte("JBSWY3DPEHPK3PXP"), bytes.Repeat([]byte("x"), 1<<16)} {
		stored, err := c.Encrypt(plain)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(stored), "v1:") {
			t.Errorf("stored as %.10s…", stored)
		}
		got, err := c.Decrypt(stored)
		if err != nil || !bytes.Equal(got, plain) {
			t.Errorf("round trip of %d bytes: %v", len(plain), err)
		}
		again, _ := c.Encrypt(plain)
		if bytes.Equal(again, stored) {
			t.Error("two encryptions are the same")
		}
	}
}

func TestKeyChange(t *testing.T) {
	p := keyFile(t, "1:"+key(1)+"\n")
	c := New(p)
	old, _ := c.Encrypt([]byte("secret"))
	if cur, err := c.Current(old); !cur || err != nil {
		t.Errorf("Current before the change = %v, %v", cur, err)
	}

	write(t, p, "1:"+key(1)+"\r\n\n  2:"+key(2)+"  \n")
	if got, err := c.Decrypt(old); err != nil || string(got) != "secret" {
		t.Errorf("old value after the change: %q, %v", got, err)
	}
	if cur, err := c.Current(old); cur || err != nil {
		t.Errorf("Current of the old value = %v, %v", cur, err)
	}
	fresh, _ := c.Encrypt([]byte("secret"))
	if !strings.HasPrefix(string(fresh), "v2:") {
		t.Errorf("new value stored as %.3s…", fresh)
	}
	if cur, err := c.Current(fresh); !cur || err != nil {
		t.Errorf("Current of the new value = %v, %v", cur, err)
	}

	write(t, p, "2:"+key(2)+"\n")
	if _, err := c.Decrypt(old); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("version 1 removed: %v", err)
	}
}

func TestTampering(t *testing.T) {
	c := New(keyFile(t, "1:"+key(1)+"\n"))
	stored, _ := c.Encrypt([]byte("refresh-token"))
	sealed, _ := base64.StdEncoding.DecodeString(string(stored[3:]))
	for i := range sealed {
		changed := bytes.Clone(sealed)
		changed[i] ^= 1
		v := append([]byte("v1:"), base64.StdEncoding.EncodeToString(changed)...)
		if _, err := c.Decrypt(v); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("byte %d changed: %v", i, err)
		}
	}
	for _, bad := range []string{"", "v1", "1:" + string(stored[3:]), "v0:" + string(stored[3:]), "vx:AA==",
		"v1:not base64!", "v1:AAAA", "v256:" + string(stored[3:])} {
		if _, err := c.Decrypt([]byte(bad)); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := c.Current([]byte("garbage")); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Current of garbage: %v", err)
	}
}

func TestKeyFile(t *testing.T) {
	short := base64.StdEncoding.EncodeToString(make([]byte, 16))
	for content, line := range map[string]string{
		"1:" + key(1) + "\n" + key(2):     "line 2",
		"0:" + key(1):                     "line 1",
		"256:" + key(1):                   "line 1",
		"x:" + key(1):                     "line 1",
		"1:" + key(1) + "\n\n1:" + key(2): "line 3",
		"1:" + short:                      "line 1",
		"1:" + strings.TrimSuffix(key(1), "=") + "!": "line 1",
		"":       "no key",
		"\n  \n": "no key",
	} {
		_, err := New(keyFile(t, content)).Encrypt([]byte("x"))
		if err == nil || !strings.Contains(err.Error(), line) {
			t.Errorf("%q: %v, want %q", content, err, line)
			continue
		}
		for _, k := range []string{key(1), key(2), short} {
			if strings.Contains(err.Error(), k) {
				t.Errorf("the error shows a key: %v", err)
			}
		}
	}
	if _, err := New(filepath.Join(t.TempDir(), "missing")).Encrypt([]byte("x")); err == nil {
		t.Error("a missing key file")
	}
}
