package storage

import (
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
)

func TestDestination(t *testing.T) {
	loc := config.Location{Name: "builds", Unsure: "review", Infected: "quarantine"}
	for _, tc := range []struct {
		outcome string
		caution bool
		want    string
	}{
		{"clean", false, "builds"},
		{"pua", false, "builds"},
		{"clean", true, "review"},
		{"pua", true, "review"},
		{"infected", false, "quarantine"},
		{"infected", true, "quarantine"},
		{"rejected", false, "review"},
		{"failed", false, "review"}, // cancelled and lost scans are failed
	} {
		if got := Destination(loc, tc.outcome, tc.caution); got != tc.want {
			t.Errorf("%s caution=%v: %q, want %q", tc.outcome, tc.caution, got, tc.want)
		}
	}
	gone := config.Location{Name: "drop", Unsure: "delete", Infected: "delete"}
	if Destination(gone, "failed", false) != "delete" || Destination(gone, "infected", false) != "delete" {
		t.Error("a delete target is returned as it is")
	}
}
