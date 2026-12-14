//go:build integration

package pipeline

import (
	"archive/zip"
	"bytes"
	"os"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/inspect"
)

// eicar is the standard test string; the compose stack's test signature is its MD5.
const eicar = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`

// A whole scan through the clamd at CHITOND_TEST_CLAMD.
func TestRealWholeScan(t *testing.T) {
	socket := os.Getenv("CHITOND_TEST_CLAMD")
	if socket == "" {
		t.Skip("CHITOND_TEST_CLAMD is not set")
	}
	p := New(&fakeInspector{d: inspect.Detection{Type: "zip"}}, engine.New(socket, 1, 150*time.Second), &fakeHashes{}, nil, 1, config.Defaults)

	var packed bytes.Buffer
	z := zip.NewWriter(&packed)
	w, err := z.Create("eicar.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(eicar)); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name     string
		data     []byte
		infected bool
	}{
		{"the test file", []byte(eicar), true},
		{"the test file in a ZIP", packed.Bytes(), true},
		{"a clean file", []byte("an ordinary file\n"), false},
	} {
		got, err := p.Scan(t.Context(), Artefact{Reader: &memory{data: c.data}, Type: "zip"}, nil)
		if err != nil || got.Result.Infected != c.infected || got.Result.Rejected {
			t.Errorf("%s: %+v, %v", c.name, got, err)
		}
	}
}
