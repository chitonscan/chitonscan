package seal

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func key(t *testing.T) string {
	t.Helper()
	b := make([]byte, KeySize)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func sealerFor(t *testing.T, lines ...string) Sealer {
	t.Helper()
	keys, err := ParseKeys([]byte(strings.Join(lines, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(keys)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var creds = Credentials{ArtifactURL: "https://a.example/x?sig=secret", CallbackURL: "https://c.example/cb", Token: "tok-123"}

// NFR-12: sealing round trip, binding to the job, tamper evidence, rotation.
func TestSealRoundTrip(t *testing.T) {
	s := sealerFor(t, "1:"+key(t))
	v, err := s.Seal("job-a", creds)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(v, "secret") || strings.Contains(v, "tok-123") {
		t.Fatal("sealed value shows plaintext")
	}
	got, err := s.Open("job-a", v)
	if err != nil || got != creds {
		t.Fatalf("Open = %v, %v", got, err)
	}
}

func TestSealIsBoundToTheJob(t *testing.T) {
	s := sealerFor(t, "1:"+key(t))
	v, _ := s.Seal("job-a", creds)
	if _, err := s.Open("job-b", v); !errors.Is(err, ErrOpen) {
		t.Fatalf("a value moved to another job opened: %v", err)
	}
}

func TestSealDetectsAFlippedBit(t *testing.T) {
	s := sealerFor(t, "1:"+key(t))
	v, _ := s.Seal("job-a", creds)
	raw, _ := base64.StdEncoding.DecodeString(v)
	for _, i := range []int{1, 13, len(raw) - 1} { // nonce, ciphertext, tag
		b := append([]byte(nil), raw...)
		b[i] ^= 1
		if _, err := s.Open("job-a", base64.StdEncoding.EncodeToString(b)); !errors.Is(err, ErrOpen) {
			t.Fatalf("flipped byte %d: %v", i, err)
		}
	}
}

func TestSealNonceIsFresh(t *testing.T) {
	s := sealerFor(t, "1:"+key(t))
	a, _ := s.Seal("j", creds)
	b, _ := s.Seal("j", creds)
	if a == b {
		t.Fatal("two seals of the same value are identical")
	}
}

func TestSealRotation(t *testing.T) {
	k1, k2 := key(t), key(t)
	old := sealerFor(t, "1:"+k1)
	v, _ := old.Seal("j", creds)
	both := sealerFor(t, "1:"+k1, "2:"+k2)
	if got, err := both.Open("j", v); err != nil || got != creds {
		t.Fatalf("a value sealed under an older key must open: %v", err)
	}
	nv, _ := both.Seal("j", creds)
	if raw, _ := base64.StdEncoding.DecodeString(nv); raw[0] != 2 {
		t.Fatalf("sealed with key version %d, want the highest, 2", raw[0])
	}
	if _, err := old.Open("j", nv); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key version: %v", err)
	}
}

func TestMalformed(t *testing.T) {
	s := sealerFor(t, "1:"+key(t))
	for _, v := range []string{"", "!!!", base64.StdEncoding.EncodeToString([]byte{1, 2, 3})} {
		if _, err := s.Open("j", v); !errors.Is(err, ErrMalformed) {
			t.Fatalf("Open(%q) = %v", v, err)
		}
	}
}

// NFR-10 rule 14.
func TestParseKeysRules(t *testing.T) {
	short := base64.StdEncoding.EncodeToString(make([]byte, 16))
	for name, in := range map[string]string{
		"empty":         "",
		"only comments": "# nothing\n",
		"short key":     "1:" + short,
		"not base64":    "1:@@@",
		"version 0":     "0:" + key(t),
		"version 256":   "256:" + key(t),
		"no colon":      key(t),
		"repeated":      "1:" + key(t) + "\n1:" + key(t),
	} {
		if _, err := ParseKeys([]byte(in)); err == nil || !strings.Contains(err.Error(), "rule 14") {
			t.Errorf("%s: err = %v, want rule 14", name, err)
		}
	}
	k := key(t)
	if _, err := ParseKeys([]byte("# note\n\n1:" + k + "\n 255:" + k + " \n")); err != nil {
		t.Fatalf("valid keys: %v", err)
	}
}

func TestErrorsNeverQuoteAKey(t *testing.T) {
	k := key(t)
	_, err := ParseKeys([]byte("300:" + k))
	if err == nil || strings.Contains(err.Error(), k) {
		t.Fatalf("error quotes the key: %v", err)
	}
}

// NFR-12: a stray %v of the credentials shows nothing.
func TestCredentialsDoNotPrint(t *testing.T) {
	for _, s := range []string{fmt.Sprintf("%v", creds), fmt.Sprintf("%+v", creds), fmt.Sprintf("%#v", creds)} {
		if strings.Contains(s, "tok-123") || strings.Contains(s, "example") {
			t.Fatalf("printed %q", s)
		}
	}
}
