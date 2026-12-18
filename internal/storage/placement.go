package storage

import "github.com/chitonscan/chitonscan/internal/config"

// The kinds of a place task.
const (
	PlaceDeliver = "deliver" // an upload to its target location, or a held upload moved by its user
	PlaceRecord  = "record"  // the outcome at a reference's origin
	PlaceHold    = "hold"    // an upload held for its user, whatever is configured
	PlaceDiscard = "discard" // a held upload its user discarded
)

// PlaceTask is what the place task carries: all it needs, so that it does not depend on the job record, which is kept
// for a day only. The worker makes it for a completing scan and the web role for a user's move or discard.
type PlaceTask struct {
	Kind string `json:"kind"`
	// To is the location delivered to, or the reference's location; Name the name delivered under, or the reference's
	// path.
	To     string `json:"to"`
	Name   string `json:"name"`
	SHA256 string `json:"sha256,omitempty"`
	Size   int64  `json:"size,omitempty"`
	// ByUser is a held upload moved by its user, which the timeline and the metric say.
	ByUser bool `json:"byUser,omitempty"`
	// Reason is why an upload is held.
	Reason  string  `json:"reason,omitempty"`
	Outcome Outcome `json:"outcome,omitempty"`
	Origin  Origin  `json:"origin,omitempty"`
}

// Destination is where an upload goes when loc is its clean target, from the scan's outcome and its caution flag: loc
// itself for Clean or PUA without caution, loc.Infected for Infected, and loc.Unsure for anything else (flagged
// caution, Rejected, Failed, a cancelled or lost scan). "delete" is returned as it is: the caller places nothing. One
// rule for a completing scan and for a held upload's move, so that a location that takes clean uploads only ever holds
// what scanned Clean or PUA.
func Destination(loc config.Location, outcome string, caution bool) string {
	switch {
	case outcome == "infected":
		return loc.Infected
	case (outcome == "clean" || outcome == "pua") && !caution:
		return loc.Name
	}
	return loc.Unsure
}
