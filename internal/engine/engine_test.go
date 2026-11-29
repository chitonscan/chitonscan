package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/clamd/clamdtest"
)

func TestParseVersion(t *testing.T) {
	v, err := ParseVersion("ClamAV 1.5.5/28192/Mon Nov 23 08:30:18 2026\x00")
	if err != nil || v.Engine != "ClamAV 1.5.5" || v.Signature != 28192 || v.Scanner() != "ClamAV 1.5.5 / 28192" {
		t.Fatalf("%+v %v", v, err)
	}
	if want := time.Date(2026, 11, 23, 8, 30, 18, 0, time.UTC); !v.BuiltAt.Equal(want) {
		t.Fatalf("built %v", v.BuiltAt)
	}
	// An engine with no signed database loaded names only itself.
	if v, err := ParseVersion("ClamAV 1.5.5\x00"); err != nil || v.Engine != "ClamAV 1.5.5" || v.Signature != 0 || !v.BuiltAt.IsZero() {
		t.Fatalf("%+v %v", v, err)
	}
	for _, bad := range []string{"", "ClamAV", "ClamAV 1.5.5/x/y"} {
		if _, err := ParseVersion(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestClamd(t *testing.T) {
	e, err := NewClamd(clamdtest.Start(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := e.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if v, err := e.Version(ctx); err != nil || v.Signature != 28192 {
		t.Fatalf("%+v %v", v, err)
	}
	if r, err := e.ScanStream(ctx, strings.NewReader("fine")); err != nil || r.Kind != Clean {
		t.Fatalf("%+v %v", r, err)
	}
	if r, err := e.ScanStream(ctx, strings.NewReader(clamdtest.Marker)); err != nil || r.Kind != Found || r.Signature != clamdtest.Signature {
		t.Fatalf("%+v %v", r, err)
	}
	// An error the engine reports is a reply; a failure to reach it is an error.
	if r, err := e.ScanPath(ctx, "/nonexistent/file"); err != nil || r.Kind != Error {
		t.Fatalf("%+v %v", r, err)
	}
	down, _ := NewClamd("unix:///nonexistent/sock")
	if _, err := down.ScanPath(ctx, "/x"); err == nil || r(down.ScanStream(ctx, strings.NewReader("x"))) == nil {
		t.Fatal("an unreachable engine must be an error")
	}
	if _, err := NewClamd("http://x"); err == nil {
		t.Fatal("bad address")
	}
}

func r(_ Reply, err error) error { return err }

func TestLimit(t *testing.T) {
	for in, want := range map[string]string{
		"Heuristics.Limits.Exceeded.MaxScanTime": "MaxScanTime",
		"Heuristics.Limits.Exceeded":             "limit",
	} {
		if got, ok := Limit(in); !ok || got != want {
			t.Errorf("%s: %q %v", in, got, ok)
		}
	}
	if _, ok := Limit("Win.Test.EICAR_HDB-1"); ok {
		t.Error("a signature is not a limit")
	}
	_ = errors.New
}
