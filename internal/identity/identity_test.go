package identity

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// RFC 6238, appendix B: the SHA-1 seed "12345678901234567890" gives these eight-digit codes.
func TestTOTPVectors(t *testing.T) {
	seed := []byte("12345678901234567890")
	for _, v := range []struct {
		unix int64
		code string
	}{
		{59, "94287082"}, {1111111109, "07081804"}, {1111111111, "14050471"},
		{1234567890, "89005924"}, {2000000000, "69279037"}, {20000000000, "65353130"},
	} {
		if got := hotp(seed, totpStep(v.unix), 8); got != v.code {
			t.Errorf("t=%d: %s, want %s", v.unix, got, v.code)
		}
		// the six-digit code is the last six of the eight
		if got := hotp(seed, totpStep(v.unix), 6); got != v.code[2:] {
			t.Errorf("t=%d: six digits %s, want %s", v.unix, got, v.code[2:])
		}
	}
}

func TestMatchTOTP(t *testing.T) {
	seed := []byte("12345678901234567890")
	now := int64(1111111109)
	cur := totpStep(now)
	for _, tc := range []struct {
		name string
		step uint64
		ok   bool
	}{
		{"current", cur, true}, {"one before", cur - 1, true}, {"one after", cur + 1, true},
		{"two before", cur - 2, false}, {"two after", cur + 2, false},
	} {
		step, ok := matchTOTP(seed, now, hotp(seed, tc.step, totpDigits))
		if ok != tc.ok || (ok && step != tc.step) {
			t.Errorf("%s: step %d, ok %v; want %d, %v", tc.name, step, ok, tc.step, tc.ok)
		}
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef", "000000 "} {
		if _, ok := matchTOTP(seed, now, bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestOTPAuthURI(t *testing.T) {
	uri := otpauthURI("alice smith", []byte("12345678901234567890"))
	for _, want := range []string{"otpauth://totp/ChitonScan:alice%20smith?", "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
		"issuer=ChitonScan", "algorithm=SHA1", "digits=6", "period=30"} {
		if !strings.Contains(uri, want) {
			t.Errorf("%s lacks %s", uri, want)
		}
	}
}

func TestRecoveryCodes(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		c, err := newRecoveryCode()
		if err != nil {
			t.Fatal(err)
		}
		if len(c) != 10 || seen[c] || strings.ContainsAny(c, "ilo01") {
			t.Fatalf("recovery code %q", c)
		}
		seen[c] = true
		shown := formatRecovery(c)
		if len(shown) != 11 || shown[5] != '-' {
			t.Fatalf("shown as %q", shown)
		}
		for _, typed := range []string{shown, c, strings.ToUpper(shown), " " + shown + " "} {
			if got, ok := normalRecovery(typed); !ok || got != c {
				t.Errorf("%q read as %q, %v; want %q", typed, got, ok, c)
			}
		}
	}
	for _, bad := range []string{"", "123456", "abcde-fghij0", "abcde-fghi", "abcdeabcdeabc", "ilo01ilo01"} {
		if _, ok := normalRecovery(bad); ok {
			t.Errorf("%q read as a recovery code", bad)
		}
	}
}

func TestPasswordRules(t *testing.T) {
	if common() == nil || len(common()) < 100 {
		t.Fatalf("common list has %d entries", len(common()))
	}
	for w := range common() {
		if len(w) < minPassword {
			t.Fatalf("%q in the list is shorter than the minimum", w)
		}
		if w != strings.ToLower(w) {
			t.Fatalf("%q in the list is not lower-case", w)
		}
	}
	var someCommon string
	for w := range common() {
		someCommon = w
		break
	}
	for _, tc := range []struct {
		pw   string
		want error
	}{
		{"short", ErrPasswordTooShort}, {"elevenchars", ErrPasswordTooShort}, {"", ErrPasswordTooShort},
		{"ünïcödé-ünïcödé", nil}, // 15 characters, more bytes
		{someCommon, ErrPasswordCommon}, {strings.ToUpper(someCommon), ErrPasswordCommon},
		{"correct horse battery staple", nil}, {"exactly12char", nil},
	} {
		if got := checkPassword(tc.pw); !errors.Is(got, tc.want) {
			t.Errorf("checkPassword(%q) = %v, want %v", tc.pw, got, tc.want)
		}
	}
}

func TestPHC(t *testing.T) {
	s := New(Deps{})
	h, err := s.hashPassword(t.Context(), "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") || strings.Count(h, "$") != 5 {
		t.Fatalf("hash %s", h)
	}
	for pw, want := range map[string]bool{"correct horse battery staple": true, "correct horse battery stapl": false, "": false} {
		if got, err := s.verifyPassword(t.Context(), pw, h); err != nil || got != want {
			t.Errorf("verify(%q) = %v, %v; want %v", pw, got, err, want)
		}
	}
	h2, _ := s.hashPassword(t.Context(), "correct horse battery staple")
	if h == h2 {
		t.Error("two hashes of one password are equal: the salt is not random")
	}
	// A hash with other parameters (a later change of settings) still verifies by its own.
	p, _ := parsePHC(h)
	if p.memory != 65536 || p.iterations != 3 || p.threads != 2 || len(p.salt) != 16 || len(p.key) != 32 {
		t.Errorf("parsed %+v", p)
	}
	for _, bad := range []string{"", "plain", "$argon2i$v=19$m=65536,t=3,p=2$AAAA$AAAA", "$argon2id$v=18$m=65536,t=3,p=2$AAAA$AAAA",
		"$argon2id$v=19$m=0,t=3,p=2$AAAA$AAAA", "$argon2id$v=19$m=65536,t=3,p=2$!!$AAAA", "$argon2id$v=19$m=65536,t=3,p=2$AAAA$",
		"$argon2id$v=19$m=65536,t=3,x=2$AAAA$AAAA", "$argon2id$v=19$m=9999999999,t=3,p=2$AAAA$AAAA"} {
		if _, ok := parsePHC(bad); ok {
			t.Errorf("%q parsed", bad)
		}
		before := hashed.Load()
		if got, err := s.verifyPassword(t.Context(), "x", bad); err != nil || got || hashed.Load() != before+1 {
			t.Errorf("verify against %q: %v, %v, %d hashes", bad, got, err, hashed.Load()-before)
		}
	}
}

func TestRandomPassword(t *testing.T) {
	a, err := randomPassword(20)
	b, _ := randomPassword(20)
	if err != nil || len(a) != 20 || a == b || strings.ContainsAny(a, "lIO01") {
		t.Errorf("%q %q %v", a, b, err)
	}
}

func TestDelay(t *testing.T) {
	want := []time.Duration{0, 1, 2, 4, 8, 16, 30, 30, 30}
	for n, w := range want {
		if got := delayFor(int64(n)); got != w*time.Second {
			t.Errorf("after %d failures: %v, want %v", n, got, w*time.Second)
		}
	}
	if delayFor(-1) != 0 || delayFor(1<<40) != 30*time.Second {
		t.Error("delayFor at its limits")
	}
}

func TestNormalUser(t *testing.T) {
	if normalUser("Alice") != "alice" || len(normalUser(strings.Repeat("A", 100))) != 64 {
		t.Error("normalUser")
	}
	if userKey("Alice") != "chiton:auth:user:alice" || srcKey("10.0.0.1") != "chiton:auth:src:10.0.0.1" {
		t.Error("keys")
	}
}

func TestIsSubmitter(t *testing.T) {
	s := New(Deps{})
	user := Principal{Kind: KindSession, UserID: "u1"}
	personal := Principal{Kind: KindPersonal, UserID: "u1", TokenID: "t"}
	group := Principal{Kind: KindGroup, GroupID: "g1", TokenID: "t2"}
	for _, tc := range []struct {
		name string
		p    Principal
		ref  ScanRef
		want bool
	}{
		{"session, own scan", user, ScanRef{UserID: "u1"}, true},
		{"personal token, own scan", personal, ScanRef{UserID: "u1", GroupID: "g9"}, true},
		{"someone else's scan", user, ScanRef{UserID: "u2", GroupID: "g1"}, false},
		{"a scan with no user", user, ScanRef{GroupID: "g1"}, false},
		{"group token, its group's scan with no user", group, ScanRef{GroupID: "g1"}, true},
		{"group token, another group", group, ScanRef{GroupID: "g2"}, false},
		{"group token, a user's scan in its group", group, ScanRef{UserID: "u1", GroupID: "g1"}, false},
		{"nobody", user, ScanRef{}, false},
	} {
		if got := s.IsSubmitter(tc.p, tc.ref); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
