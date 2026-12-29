package queue

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/redis/go-redis/v9"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/obs"
)

func TestTaskID(t *testing.T) {
	for _, tc := range []struct {
		t    Task
		want string
	}{
		{Task{Kind: KindPrepare, ScanID: "s"}, "s:prepare"},
		{Task{Kind: KindScan, ScanID: "s"}, "s:scan"},
		{Task{Kind: KindScanResume, ScanID: "s"}, "s:scan:resume"},
		{Task{Kind: KindPart, ScanID: "s", N: 12}, "s:p12"},
		{Task{Kind: KindFinish, ScanID: "s"}, "s:finish"},
		{Task{Kind: KindPlace, ScanID: "s"}, "s:place"},
		{Task{Kind: KindCallback, ScanID: "s"}, "s:callback"},
		{Task{Kind: KindLost, Period: "2026-12-11T10:15Z"}, "lost:2026-12-11T10:15Z"},
		{Task{Kind: KindRetention, Period: "2026-12-11"}, "retention:2026-12-11"},
	} {
		if got := tc.t.id(); got != tc.want {
			t.Errorf("%+v: id %q, want %q", tc.t, got, tc.want)
		}
		if _, ok := queueOf[tc.t.Kind]; !ok {
			t.Errorf("%s has no queue", tc.t.Kind)
		}
	}
}

func TestFieldsSkipsZero(t *testing.T) {
	got := fields(&Job{ID: "x", Owner: "o", NoCache: true, Size: 3})
	want := []any{"owner", "o", "size", int64(3), "nocache", true}
	if !slices.Equal(got, want) {
		t.Errorf("fields = %v, want %v", got, want)
	}
}

func TestOptions(t *testing.T) {
	off := false
	dep := &config.Deployment{}
	dep.Valkey.Address = "valkey:6379"
	dep.Valkey.PasswordFile = t.TempDir() + "/missing"
	o, err := Options(dep)
	if err != nil {
		t.Fatal(err)
	}
	if o.TLSConfig == nil || o.TLSConfig.ServerName != "valkey" {
		t.Errorf("TLS is on by default, for the address's host: %+v", o.TLSConfig)
	}
	if _, _, err := o.CredentialsProviderContext(t.Context()); err == nil {
		t.Error("a missing password file is an error")
	}
	dep.Valkey.TLS = &off
	if o, _ = Options(dep); o.TLSConfig != nil {
		t.Error("valkey.tls false turns TLS off")
	}
	dep.Valkey.TLS = nil
	dep.Valkey.CA = t.TempDir() + "/missing"
	if _, err := Options(dep); err == nil {
		t.Error("an unreadable valkey.ca is an error")
	}
}

func TestHookUnreachable(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close() // nothing listens there now

	c := newValkey(&redis.Options{Addr: addr, MaxRetries: -1})
	defer func() { _ = c.Close() }()
	up := obs.DependencyUp.WithLabelValues("valkey")
	up.Set(1)
	if err := c.Ping(t.Context()).Err(); err == nil {
		t.Fatal("ping of a closed port succeeded")
	}
	if v := testutil.ToFloat64(up); v != 0 {
		t.Errorf("dependency_up after a refused connection = %v, want 0", v)
	}

	up.Set(1)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_ = c.Ping(ctx).Err()
	if v := testutil.ToFloat64(up); v != 1 {
		t.Errorf("dependency_up after a cancelled call = %v, want unchanged 1", v)
	}
}

func TestUnavailable(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	c := newValkey(&redis.Options{Addr: addr, MaxRetries: -1})
	defer func() { _ = c.Close() }()
	refused := c.Ping(t.Context()).Err()

	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"refused", fmt.Errorf("queue: read job: %w", refused), true},
		{"pool timeout", fmt.Errorf("queue: read job: %w", redis.ErrPoolTimeout), true},
		{"answered", redis.Nil, false},
		{"script", ErrAlreadyDecided, false},
		{"cancelled", context.Canceled, false},
		{"other", errors.New("x"), false},
		{"nil", nil, false},
	} {
		if got := Unavailable(tc.err); got != tc.want {
			t.Errorf("%s (%v): %v, want %v", tc.name, tc.err, got, tc.want)
		}
	}
}

func TestWebhookInTheJobRecord(t *testing.T) {
	hook := Webhook{URL: "https://repo.example/a?sig=artefact-secret", Token: "host-credential", //nolint:gosec // test values
		CallbackURL: "https://repo.example/hook?sig=callback-secret", KeyID: "t-1"}
	enc, err := hook.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := (&Job{WebhookJSON: enc}).Webhook()
	if err != nil || got == nil || *got != hook {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
	if none, err := (&Job{}).Webhook(); none != nil || err != nil {
		t.Errorf("an upload has none: %+v, %v", none, err)
	}
	if _, err := (&Job{WebhookJSON: "{"}).Webhook(); err == nil {
		t.Error("a damaged field is an error")
	}
	// Whatever is logged or printed holds neither the addresses' query nor the credential.
	for _, out := range []string{fmt.Sprint(hook), fmt.Sprintf("%+v", hook), fmt.Sprintf("%#v", hook), fmt.Sprint(&hook),
		logged(hook)} {
		for _, secret := range []string{"artefact-secret", "callback-secret", "host-credential"} {
			if strings.Contains(out, secret) {
				t.Errorf("%q holds %q", out, secret)
			}
		}
	}
}

func logged(v any) string {
	var b strings.Builder
	slog.New(slog.NewJSONHandler(&b, nil)).Info("x", "webhook", v)
	return b.String()
}
