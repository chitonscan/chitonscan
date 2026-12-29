package storage

import (
	"fmt"
	"strings"
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
)

// Result for every outcome, with and without caution; Plan gives tag, move or delete for each result, in both flows.
func TestResultAndPlan(t *testing.T) {
	for _, tc := range []struct {
		outcome string
		caution bool
		want    string
	}{
		{"clean", false, "clean"},
		{"pua", false, "pua"},
		{"clean", true, "unsure"},
		{"pua", true, "unsure"},
		{"infected", false, "infected"},
		{"infected", true, "infected"},
		{"rejected", false, "unsure"},
		{"rejected", true, "unsure"},
		{"failed", false, "unsure"}, // cancelled and lost scans are failed
		{"failed", true, "unsure"},
	} {
		if got := Result(tc.outcome, tc.caution); got != tc.want {
			t.Errorf("%s caution=%v: %q, want %q", tc.outcome, tc.caution, got, tc.want)
		}
	}

	keep, del := config.Setting{Keep: true}, config.Setting{Delete: true}
	to := func(path string) config.Setting { return config.Setting{To: &config.Storage{Path: path}} }
	tag := config.Location{Name: "t", Flow: config.FlowTag, Clean: keep, PUA: del, Infected: keep, Unsure: del}
	move := config.Location{Name: "m", Flow: config.FlowMove, Clean: to("/c"), PUA: to("/p"), Infected: del,
		Unsure: to("/u")}
	for _, tc := range []struct {
		loc          config.Location
		result, kind string
		path         string
	}{
		{tag, ResultClean, PlaceTag, ""},
		{tag, ResultPUA, PlaceDelete, ""},
		{tag, ResultInfected, PlaceTag, ""},
		{tag, ResultUnsure, PlaceDelete, ""},
		{move, ResultClean, PlaceMove, "/c"},
		{move, ResultPUA, PlaceMove, "/p"},
		{move, ResultInfected, PlaceDelete, ""},
		{move, ResultUnsure, PlaceMove, "/u"},
	} {
		got := Plan(tc.loc, tc.result)
		if got != (PlaceTask{Kind: tc.kind, Location: tc.loc.Name, To: config.Storage{Path: tc.path}}) {
			t.Errorf("%s %s: %+v", tc.loc.Name, tc.result, got)
		}
	}
}

func TestSignaturesAreCutAtAWholeSignature(t *testing.T) {
	list := func(n int) []string {
		var s []string
		for i := range n {
			s = append(s, fmt.Sprintf("Win.Trojan.Sample-%04d", i))
		}
		return s
	}
	if got := JoinSignatures(append(list(3), list(3)...)); got != "Win.Trojan.Sample-0000 Win.Trojan.Sample-0001 Win.Trojan.Sample-0002" {
		t.Errorf("a short list is whole and each once: %q", got)
	}
	for _, n := range []int{12, 13, 200} {
		got := JoinSignatures(list(n))
		if len(got) > maxSignatures {
			t.Fatalf("%d signatures: %d bytes, over %d", n, len(got), maxSignatures)
		}
		cut := strings.LastIndex(got, " +")
		if cut < 0 {
			t.Fatalf("%d signatures: no count of the rest in %q", n, got)
		}
		kept := strings.Split(got[:cut], " ")
		for i, k := range kept {
			if k != list(n)[i] {
				t.Fatalf("%d signatures: %q is not a whole signature", n, k)
			}
		}
		if want := fmt.Sprintf(" +%d more", n-len(kept)); got[cut:] != want {
			t.Errorf("%d signatures: the tail %q, want %q", n, got[cut:], want)
		}
		if len(got)+len(" Win.Trojan.Sample-0000") <= maxSignatures {
			t.Errorf("%d signatures: another would have fit", n)
		}
	}
	// A character S3 does not allow in a tag becomes "_".
	if got := JoinSignatures([]string{"Heur.A!b,c é"}); got != "Heur.A_b_c__" {
		t.Errorf("a name with characters a tag cannot hold: %q", got)
	}
	// One name longer than the tag: only the count.
	if got := JoinSignatures([]string{strings.Repeat("x", 300), "b"}); got != "+2 more" {
		t.Errorf("a name that cannot fit: %q", got)
	}
}
