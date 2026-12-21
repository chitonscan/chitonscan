package store

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

func TestPartSize(t *testing.T) {
	const gib, tib = int64(1) << 30, int64(1) << 40
	for _, max := range []int64{0, 1, 4 * gib, 156 * gib, 157 * gib, tib, 5 * tib} {
		ps := partSize(max)
		if ps < minPartSize || ps%mib != 0 {
			t.Errorf("max %d: part size %d is not a whole MiB of at least 16 MiB", max, ps)
		}
		if parts := (max + 1 + ps - 1) / ps; parts > maxParts {
			t.Errorf("max %d: %d parts of %d, over S3's limit", max, parts, ps)
		}
	}
	if ps := partSize(4 * gib); ps != minPartSize {
		t.Errorf("the default scan.max_total_bytes takes %d parts, want 16 MiB", ps)
	}
}

func TestExpiry(t *testing.T) {
	got := expiry(`expiry-date="Fri, 23 Dec 2026 00:00:00 GMT", rule-id="held"`)
	if want := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Errorf("expiry = %v, want %v", got, want)
	}
	for _, h := range []string{"", `rule-id="x"`, `expiry-date="nonsense"`} {
		if got := expiry(h); !got.IsZero() {
			t.Errorf("%q: %v, want zero", h, got)
		}
	}
}

func rule(days int32, enabled bool, f *types.LifecycleRuleFilter) types.LifecycleRule {
	st := types.ExpirationStatusEnabled
	if !enabled {
		st = types.ExpirationStatusDisabled
	}
	return types.LifecycleRule{Status: st, Filter: f, Expiration: &types.LifecycleExpiration{Days: aws.Int32(days)}}
}

func tagged(prefix, v string) *types.LifecycleRuleFilter {
	return &types.LifecycleRuleFilter{And: &types.LifecycleRuleAndOperator{Prefix: aws.String(prefix),
		Tags: []types.Tag{{Key: aws.String("chitonscan"), Value: aws.String(v)}}}}
}

func TestCheckRules(t *testing.T) {
	const p = "x/artefacts/"
	all := &types.LifecycleRuleFilter{Prefix: aws.String(p)}
	good := []types.LifecycleRule{rule(2, true, tagged(p, "working")), rule(30, true, tagged(p, "held")), rule(30, true, all)}
	week := 7 * 24 * time.Hour
	if err := checkRules(good, p, 25*time.Hour); err != nil {
		t.Errorf("the three rules: %v", err)
	}

	// The Prefix-and-Tag form and the legacy top-level prefix are read too.
	other := []types.LifecycleRule{
		rule(2, true, &types.LifecycleRuleFilter{Prefix: aws.String(p),
			Tag: &types.Tag{Key: aws.String("chitonscan"), Value: aws.String("working")}}),
		rule(30, true, tagged(p, "held")),
		{Status: types.ExpirationStatusEnabled, Prefix: aws.String(p), Expiration: &types.LifecycleExpiration{Days: aws.Int32(30)}},
	}
	if err := checkRules(other, p, time.Hour); err != nil {
		t.Errorf("other filter forms: %v", err)
	}

	for _, tc := range []struct {
		name  string
		rules []types.LifecycleRule
		want  string
	}{
		{"none", nil, "chitonscan=working"},
		{"no working", good[1:], "chitonscan=working"},
		{"no held", []types.LifecycleRule{good[0], good[2]}, "chitonscan=held"},
		{"no backstop", good[:2], "no tag filter"},
		{"disabled", []types.LifecycleRule{rule(2, false, tagged(p, "working")), good[1], good[2]}, "chitonscan=working"},
		{"other prefix", []types.LifecycleRule{rule(2, true, tagged("artefacts/", "working")), good[1], good[2]},
			"chitonscan=working"},
		{"short working", good, "sooner than"},
	} {
		min := time.Hour
		if tc.name == "short working" {
			min = week
		}
		err := checkRules(tc.rules, p, min)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error naming %q", tc.name, err, tc.want)
		}
	}
}

func TestReadCredentials(t *testing.T) {
	f := filepath.Join(t.TempDir(), "creds.json")
	if err := os.WriteFile(f, []byte(`{"accessKey":"a","secretKey":"s"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := readCredentials(f)
	if err != nil || c.AccessKeyID != "a" || c.SecretAccessKey != "s" || !c.CanExpire || c.Expires.After(time.Now()) {
		t.Errorf("credentials %+v, %v: want a and s, already expired", c, err)
	}
	if err := os.WriteFile(f, []byte(`not json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readCredentials(f); err == nil || strings.Contains(err.Error(), "not json") {
		t.Errorf("a bad file: %v; the error must not quote it", err)
	}
}

func TestUnavailable(t *testing.T) {
	if !Unavailable(&net.OpError{Op: "dial", Err: errors.New("refused")}) {
		t.Error("a network error is unavailable")
	}
	if Unavailable(ErrNotFound) || Unavailable(errors.New("x")) {
		t.Error("other errors are not")
	}
}

// The check accepts what the table makes, and refuses it with any one of the three rules gone, so the check and
// SetLifecycle, which are both written from the table, cannot disagree.
func TestTheCheckAcceptsWhatTheTableMakes(t *testing.T) {
	const p = "x/artefacts/"
	var rules []types.LifecycleRule
	for _, want := range lifecycleRules {
		days := int32(2)
		if want.held {
			days = 30
		}
		f := &types.LifecycleRuleFilter{Prefix: aws.String(p)}
		if want.value != "" {
			f = tagged(p, want.value)
		}
		rules = append(rules, rule(days, true, f))
	}
	if err := checkRules(rules, p, 25*time.Hour); err != nil {
		t.Fatalf("the rules the table makes: %v", err)
	}
	if len(rules) != 3 {
		t.Fatalf("the table has %d rules, the system design names three", len(rules))
	}
	for i, want := range lifecycleRules {
		without := append(slices.Clone(rules[:i]), rules[i+1:]...)
		if err := checkRules(without, p, time.Hour); err == nil || !strings.Contains(err.Error(), want.name) {
			t.Errorf("without %s: %v, want an error naming it", want.name, err)
		}
	}
}
