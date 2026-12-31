package storage

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/chitonscan/chitonscan/internal/config"
)

// The kinds of a place task.
const (
	PlaceTag     = "tag"     // tags on an upload in a tag location
	PlaceMove    = "move"    // the working copy written to a destination
	PlaceDelete  = "delete"  // an upload whose result's setting is delete
	PlaceHold    = "hold"    // an upload held for its user, whatever is configured
	PlaceDiscard = "discard" // a held upload its user discarded
)

// PlaceTask is what the place task carries: all it needs, so that it does not depend on the job record, which is kept
// for a day only. The worker makes it for a completing scan and the web role for a held upload that is placed or
// discarded.
type PlaceTask struct {
	Kind     string         `json:"kind"`
	Location string         `json:"location,omitempty"` // the location, which placed_to records
	To       config.Storage `json:"to,omitzero"`        // move: the destination
	At       At             `json:"at,omitzero"`        // tag, delete and discard of an upload in a tag location
	Name     string         `json:"name,omitempty"`     // move
	SHA256   string         `json:"sha256,omitempty"`
	Size     int64          `json:"size,omitempty"`
	Tags     Tags           `json:"tags,omitzero"` // tag
	// ByUser is a held upload placed by its user, which the timeline and the metric say.
	ByUser bool `json:"byUser,omitempty"`
	// Reason is why an upload is held.
	Reason string `json:"reason,omitempty"`
	// Change is set on a correction's or a delete's task, whose At is the upload as it was.
	Change string `json:"change,omitempty"`
}

// Volume reports whether the task touches a volume: To or At has a path.
func (t PlaceTask) Volume() bool { return t.To.Path != "" || t.At.Path != "" }

// The results a location has a setting for.
const (
	ResultClean    = "clean"
	ResultPUA      = "pua"
	ResultInfected = "infected"
	ResultUnsure   = "unsure"
)

// Result is clean, pua, infected or unsure, from a scan's outcome and caution flag: infected is always infected, and
// anything that did not scan Clean or PUA without caution is unsure.
func Result(outcome string, caution bool) string {
	switch {
	case outcome == ResultInfected:
		return ResultInfected
	case (outcome == ResultClean || outcome == ResultPUA) && !caution:
		return outcome
	}
	return ResultUnsure
}

// Plan is the task for an upload with that result at loc: tag, move or delete.
func Plan(loc config.Location, result string) PlaceTask {
	s := loc.Setting(result)
	switch {
	case s.Delete:
		return PlaceTask{Kind: PlaceDelete, Location: loc.Name}
	case loc.Flow == config.FlowTag:
		return PlaceTask{Kind: PlaceTag, Location: loc.Name}
	}
	t := PlaceTask{Kind: PlaceMove, Location: loc.Name}
	if s.To != nil {
		t.To = *s.To
	}
	return t
}

// Tags are the four tags of an upload kept in a tag location.
type Tags struct {
	Outcome    string `json:"outcome,omitempty"` // clean, pua, infected or unsure
	ScanID     string `json:"scanId,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	Signatures string `json:"signatures,omitempty"` // as JoinSignatures gives them
}

// maxSignatures is the longest value of the signatures tag, which S3 limits.
const maxSignatures = 256

// JoinSignatures is the value of the signatures tag: the names, each once, in order, separated by a space. S3 allows a
// tag only letters, digits and "_ . : / = + - @" (and spaces), so any other character in a name becomes "_". Where
// they do not fit the tag they are cut at a whole signature and end with the count of those left out:
// "Sig.A Sig.B +12 more".
func JoinSignatures(signatures []string) string {
	var names []string
	seen := map[string]bool{}
	for _, s := range signatures {
		name := strings.Map(tagRune, s)
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	if all := strings.Join(names, " "); len(all) <= maxSignatures {
		return all
	}
	// The most whole signatures that leave room for the count of the rest.
	kept, size := 0, 0
	for i, n := range names {
		size += len(n)
		if i > 0 {
			size++
		}
		if size+1+len(more(len(names)-i-1)) > maxSignatures {
			break
		}
		kept = i + 1
	}
	if kept == 0 {
		return more(len(names))
	}
	return strings.Join(names[:kept], " ") + " " + more(len(names)-kept)
}

// tagRune is r if an S3 tag value may hold it as part of a name, otherwise "_".
func tagRune(r rune) rune {
	if r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r)) || strings.ContainsRune("_.:/=+-@", r) {
		return r
	}
	return '_'
}

// more is the tail of a cut list: how many signatures it leaves out.
func more(n int) string { return fmt.Sprintf("+%d more", n) }
