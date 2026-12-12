//go:build integration

package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// eicar is the standard test string; the compose stack's test signature (deploy/compose/clamd/signatures) is its MD5.
const eicar = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`

// streamMaxLength is the StreamMaxLength of deploy/compose/clamd/clamd.conf.
const streamMaxLength = 64 << 20

// realEngine is an Engine on the clamd at CHITOND_TEST_CLAMD; the test is skipped when it is not set.
func realEngine(t *testing.T, poolSize int) *Engine {
	t.Helper()
	socket := os.Getenv("CHITOND_TEST_CLAMD")
	if socket == "" {
		t.Skip("CHITOND_TEST_CLAMD is not set")
	}
	return New(socket, poolSize, 150*time.Second)
}

func TestRealScan(t *testing.T) {
	e := realEngine(t, 1)
	got, err := e.Scan(t.Context(), strings.NewReader(eicar))
	if err != nil || got.Clean || !strings.HasPrefix(got.Signature, "ChitonScan.Test.EICAR") {
		t.Errorf("EICAR: %+v, %v, want a ChitonScan.Test.EICAR signature", got, err)
	}
	got, err = e.Scan(t.Context(), strings.NewReader("an ordinary file\n"))
	if err != nil || !got.Clean {
		t.Errorf("a clean file: %+v, %v", got, err)
	}
	got, err = e.Scan(t.Context(), bytes.NewReader(nil))
	if err != nil || !got.Clean {
		t.Errorf("an empty stream: %+v, %v", got, err)
	}
	// A stream of several chunks, the last one short, is scanned to its end.
	got, err = e.Scan(t.Context(), io.LimitReader(zeros{}, 3<<20+512<<10))
	if err != nil || !got.Clean {
		t.Errorf("3.5 MiB of zeros: %+v, %v", got, err)
	}
}

// TestRealSizeLimit sends streams over StreamMaxLength. clamd answers and closes while the worker is still writing,
// so this is the read after a failed write, against the real thing; repeated, because it is a race between the reset
// and the reply.
func TestRealSizeLimit(t *testing.T) {
	e := realEngine(t, 4)
	for i := range 60 {
		_, err := e.Scan(t.Context(), io.LimitReader(zeros{}, streamMaxLength+(2<<20)))
		if !errors.Is(err, ErrSizeLimit) {
			t.Fatalf("run %d: %v, want ErrSizeLimit", i, err)
		}
	}
	// A stream just inside the limit is scanned.
	got, err := e.Scan(t.Context(), io.LimitReader(zeros{}, streamMaxLength))
	if err != nil || !got.Clean {
		t.Errorf("a stream of StreamMaxLength: %+v, %v", got, err)
	}
}

func TestRealCommands(t *testing.T) {
	e := realEngine(t, 1)
	if err := e.Ping(t.Context()); err != nil {
		t.Errorf("Ping: %v", err)
	}
	v, err := e.Version(t.Context())
	if err != nil || v.Engine == "" {
		t.Fatalf("Version: %+v, %v", v, err)
	}
	// The test signatures are not a daily database, so clamd reports no signature version.
	if v.Signature != "" || !v.BuiltAt.IsZero() {
		t.Errorf("Version with the test signatures: %+v, want no signature version", v)
	}
	if err := e.Reload(t.Context()); err != nil {
		t.Errorf("Reload: %v", err)
	}
	// clamd keeps answering, and still finds EICAR, while and after it reloads.
	for range 20 {
		got, err := e.Scan(t.Context(), strings.NewReader(eicar))
		if err != nil || got.Clean {
			t.Fatalf("EICAR after Reload: %+v, %v", got, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestRealConcurrent(t *testing.T) {
	e := realEngine(t, 4)
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			body, infected := "clean file "+string(rune('a'+i%26)), i%2 == 0
			if infected {
				body = eicar
			}
			got, err := e.Scan(t.Context(), strings.NewReader(body))
			if err != nil || got.Clean == infected {
				t.Errorf("scan %d: %+v, %v", i, got, err)
			}
		})
	}
	wg.Wait()
}

func TestRealCancel(t *testing.T) {
	e := realEngine(t, 1)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	_, err := e.Scan(ctx, &blocked{ctx: ctx})
	if !errors.Is(err, context.Canceled) || time.Since(start) > 3*time.Second {
		t.Errorf("Scan: %v after %v, want context.Canceled at once", err, time.Since(start))
	}
	// The slot was given back, and clamd is fine.
	pingCtx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	if err := e.Ping(pingCtx); err != nil {
		t.Errorf("Ping after a cancelled scan: %v", err)
	}
}
