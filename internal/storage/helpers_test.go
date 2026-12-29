package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
)

// The compose stack's SeaweedFS identity (deploy/compose/seaweedfs/s3.json).
const testCreds = `{"accessKey":"chitonscan","secretKey":"chitonscan-test-secret"}` //nolint:gosec // the compose stack's test credential

// env is Locations over a configuration the test sets, with a credentials directory and a volume on a temporary
// directory.
type env struct {
	t     *testing.T
	l     *Locations
	cfg   *config.Snapshot
	dir   string // the volume
	creds string // the credentials file
}

// newVolumeEnv is an env with no S3.
func newVolumeEnv(t *testing.T) *env {
	t.Helper()
	credsDir := t.TempDir()
	e := &env{t: t, cfg: &config.Snapshot{Locations: map[string]config.Location{}}, dir: t.TempDir(),
		creds: filepath.Join(credsDir, "keys")}
	if err := os.WriteFile(e.creds, []byte(testCreds), 0o600); err != nil {
		t.Fatal(err)
	}
	e.l = New(Deps{Config: func() *config.Snapshot { return e.cfg }, CredentialsDir: credsDir})
	return e
}

func hashesOf(b []byte) Hashes {
	sum := sha256.Sum256(b)
	return Hashes{SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b))}
}

func source(b []byte) Source {
	return func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
}

func pattern(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i%251)
	}
	return b
}

func reason(err error) string {
	r, _ := ReasonOf(err)
	return r
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("the working copy failed") }

// failing is a source that fails after b.
func failing(b []byte) Source {
	return func(context.Context) (io.ReadCloser, error) {
		return io.NopCloser(io.MultiReader(bytes.NewReader(b), errReader{})), nil
	}
}
