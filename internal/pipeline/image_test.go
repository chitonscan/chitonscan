//go:build integration && inspector

package pipeline

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/obs"
)

// The inspector's tools, in the image the test runs in.
const (
	imageExec     = "/usr/local/bin/inspect-exec"
	imageChitond  = "/usr/local/bin/chitond"
	imageMagika   = "/usr/local/bin/magika-pipe"
	imageBinwalk  = "/usr/local/bin/binwalk-pipe"
	imageSevenZip = "/usr/lib/7zip/7z"
)

// startInspector runs the inspector as the image has it and returns its client once it answers.
func startInspector(t *testing.T) *inspect.Client {
	t.Helper()
	dir, err := os.MkdirTemp("", "i")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	sup, err := inspect.NewSupervisor(inspect.Config{Exec: imageExec, Self: []string{imageChitond, "inspect"},
		Magika: imageMagika, Binwalk: imageBinwalk, SevenZip: imageSevenZip, WorkDir: work, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sup.Close)
	socket := filepath.Join(dir, "s")
	ctx, stop := context.WithCancel(t.Context())
	t.Cleanup(stop)
	go func() { _ = sup.Serve(ctx, socket, time.Second) }()
	client := inspect.NewClient(socket, time.Minute)
	for until := time.Now().Add(time.Minute); client.Ping(t.Context()) != nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatal("the inspector is not ready")
		}
	}
	return client
}

// A 7-Zip archive with its headers encrypted cannot be listed without the password, which is what an interactive scan
// waits for in Prepare's bomb check. This runs 7-Zip itself on one made with -mhe=on (testdata/containers/closed.7z,
// password "sec ret").
func TestPrepareClosedSevenZip(t *testing.T) {
	client := startInspector(t)
	data, err := os.ReadFile("../inspect/testdata/containers/closed.7z")
	if err != nil {
		t.Fatal(err)
	}
	settings := config.Defaults()
	for name, c := range map[string]struct {
		interactive bool
		password    obs.Secret
		needs       bool
		reason      string
	}{
		"interactive, none":     {true, "", true, ""},
		"not interactive, none": {false, "", false, ReasonEncryptedNoPassword},
		"interactive, wrong":    {true, "wrong", false, ReasonEncryptedWrongPassword},
		"interactive, right":    {true, "sec ret", false, ""},
	} {
		p := New(client, &fakeEngine{}, &fakeHashes{}, nil, 1, func() config.Settings { return settings })
		got, err := p.Prepare(t.Context(), Artefact{Reader: &memory{data: data}, Interactive: c.interactive, Passwords: secrets(c.password)})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.NeedsPassword != c.needs || got.Found.Reason != c.reason || got.Decided != (c.reason != "") {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
