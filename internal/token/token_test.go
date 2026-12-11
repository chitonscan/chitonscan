package token

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"
)

func TestNew(t *testing.T) {
	for _, kind := range []Kind{Personal, Group} {
		a, err := New(kind)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := New(kind)
		if a.Value == b.Value {
			t.Error("two tokens are the same")
		}
		k, hash, ok := Parse(a.Value)
		if !ok || k != kind || hash != a.Hash || hash != sha256.Sum256([]byte(a.Value)) {
			t.Errorf("Parse(%s) = %s, %x, %v", a.Value, k, hash, ok)
		}
		if !strings.HasPrefix(a.Value, string(kind)+"_") || len(a.Value) != 68 || a.Ident != a.Value[4:12] {
			t.Errorf("token %+v", a)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	good, _ := New(Personal)
	body := good.Value[4:]
	for name, s := range map[string]string{
		"empty":            "",
		"wrong prefix":     "csx_" + body,
		"upper-case kind":  "CSP_" + body,
		"short":            good.Value[:67],
		"long":             good.Value + "0",
		"upper-case body":  "csp_A" + body[1:],
		"non-hex body":     "csp_g" + body[1:],
		"no underscore":    "csp-" + body,
		"underscore moved": "cs_p" + body,
	} {
		if _, _, ok := Parse(s); ok {
			t.Errorf("%s: %q accepted", name, s)
		}
	}
}

func FuzzParse(f *testing.F) {
	good, _ := New(Group)
	f.Add(good.Value)
	f.Add("csp_" + strings.Repeat("0", 64))
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		if kind, hash, ok := Parse(s); ok && (hash != sha256.Sum256([]byte(s)) || !strings.HasPrefix(s, string(kind)+"_")) {
			t.Fatalf("Parse(%q) = %s, %x", s, kind, hash)
		}
	})
}

func TestWebhookSecret(t *testing.T) {
	secret, err := NewWebhookSecret()
	if err != nil {
		t.Fatal(err)
	}
	b64, ok := strings.CutPrefix(secret, "whsec_")
	key, err := base64.StdEncoding.DecodeString(b64)
	if !ok || err != nil || len(key) != 32 {
		t.Fatalf("secret %q: %d bytes, %v", secret, len(key), err)
	}

	// The library reads the secret, and verifies what the specification signs with it.
	wh, err := standardwebhooks.NewWebhook(secret)
	if err != nil {
		t.Fatal(err)
	}
	id, ts, payload := "msg_1", strconv.FormatInt(time.Now().Unix(), 10), []byte(`{"scanId":"x"}`)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + ts + "." + string(payload)))
	h := http.Header{}
	h.Set("webhook-id", id)
	h.Set("webhook-timestamp", ts)
	h.Set("webhook-signature", "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	if err := wh.Verify(payload, h); err != nil {
		t.Errorf("the library refuses: %v", err)
	}
}
