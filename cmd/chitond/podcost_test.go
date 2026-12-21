package main

import (
	"io"
	"log/slog"
	"testing"
)

// Outside a cluster the pod-deletion cost is off, and nothing is started.
func TestPodCostIsOffWithoutAServiceAccount(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	none := func(string) string { return "" }
	if p := podCostPart(log, t.TempDir(), none, func() int { return 0 }); p != nil {
		t.Error("a part was made with no service account")
	}
}
