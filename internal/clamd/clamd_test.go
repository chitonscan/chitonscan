package clamd_test

import (
	"context"
	"strings"
	"testing"

	"github.com/chitonscan/chitonscan/internal/clamd"
	"github.com/chitonscan/chitonscan/internal/clamd/clamdtest"
)

func TestParseReply(t *testing.T) {
	cases := []struct {
		in       string
		infected bool
		sig      string
		err      bool
	}{
		{"stream: OK", false, "", false},
		{"/w/f: Win.Test.EICAR_HDB-1 FOUND", true, "Win.Test.EICAR_HDB-1", false},
		{"/w/f: lstat() failed: No such file or directory. ERROR", false, "", true},
		{"INSTREAM size limit exceeded. ERROR", false, "", true},
		{"garbage", false, "", true},
	}
	for _, c := range cases {
		r, err := clamd.ParseReply(c.in)
		if (err != nil) != c.err || r.Infected != c.infected || r.Signature != c.sig {
			t.Errorf("%q: got %+v, %v", c.in, r, err)
		}
	}
}

func TestClient(t *testing.T) {
	cl, err := clamd.New(clamdtest.Start(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := cl.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if v, err := cl.Version(ctx); err != nil || !strings.HasPrefix(v, "ClamAV") {
		t.Fatalf("version %q %v", v, err)
	}
	r, err := cl.ScanStream(ctx, strings.NewReader("hello"))
	if err != nil || r.Infected {
		t.Fatalf("clean stream: %+v %v", r, err)
	}
	r, err = cl.ScanStream(ctx, strings.NewReader("xx"+clamdtest.Marker+"yy"))
	if err != nil || !r.Infected || r.Signature != clamdtest.Signature {
		t.Fatalf("infected stream: %+v %v", r, err)
	}
	if _, err := cl.ScanPath(ctx, "/nonexistent"); err == nil {
		t.Fatal("expected error for missing path")
	}
}

func TestNewRejectsBadAddr(t *testing.T) {
	if _, err := clamd.New("nope"); err == nil {
		t.Fatal("expected error")
	}
}
