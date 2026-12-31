// Package inspect is the inspector: the supervisor that runs the tools which read untrusted content, confined, in the
// inspector container, and the worker's client for it. It depends on obs only.
package inspect

import (
	"io"
	"slices"
)

// The samples the detection methods read from each end of an artefact.
const (
	// EndsSize is what magic reads from each end.
	EndsSize = 64 << 10
	// sampleSize is what the content model reads from each end.
	sampleSize = 4 << 10
)

// The caution reasons the three methods can give.
const (
	ReasonTypeDisagreement = "type_disagreement"
	ReasonTypeUnknown      = "type_unknown"
	ReasonEmbedded         = "embedded"
	ReasonPolyglot         = "polyglot"
)

// DetectInput is one artefact or archive entry.
//
// Head and Tail are its first and last EndsSize bytes, all of a shorter one in both, and Size its length. A caller that
// does not have them yet, as the walker does not for an entry it is extracting, leaves Head nil: Detect then reads
// Stream to its end and takes them from it.
type DetectInput struct {
	Head, Tail []byte
	Size       int64     // the artefact's length, or -1 when it is not known
	Stream     io.Reader // the whole artefact, for the embedded search
	// EmbeddedMax is scan.embedded_max_bytes: a larger artefact is not searched.
	EmbeddedMax int64
}

// Detection is what the three methods say of an artefact.
type Detection struct {
	Type string // the agreed type; empty when no method names one
	// Magic, Model and Embedded are each method's own answer, empty when it had none.
	Magic, Model, Embedded string
	Reasons                []string // caution reasons
	// Entropy and Threshold are what type_unknown rests on, and are set with it.
	Entropy, Threshold float64
	// Hidden and Second are the first of what the embedded search found that gave embedded, and polyglot.
	Hidden, Second *Signature
	// Unidentified is an artefact that neither magic nor the embedded search names. The content model's answer is a type
	// but does not identify it.
	Unidentified bool
	// EmbeddedSkipped is an artefact too large for the embedded search. It is not a caution reason.
	EmbeddedSkipped bool
	// RAROffsets are the offsets of the Rar! marks the embedded search found past the start, in order: where a RAR
	// appended to a program may begin, which only a listing confirms.
	RAROffsets []int64
}

// NeedsEntropy reports that WithEntropy's answer depends on the entropy: the artefact is unidentified, or magic names
// it text. Magic's own answer decides, not the agreed type, which the content model can make mail.
func (d Detection) NeedsEntropy() bool {
	return d.Unidentified || d.Magic == textType
}

// WithEntropy adds the type_unknown reason to an artefact whose highest window entropy, from a Meter fed in the pass
// that hashed it, says that it holds what clamd cannot see into: at least ShortThreshold when it is unidentified and
// size, its length, is under Window, and at least Threshold when it is longer or magic names it text.
func (d Detection) WithEntropy(highest float64, size int64) Detection {
	threshold := Threshold
	if d.Unidentified && size < Window {
		threshold = ShortThreshold
	}
	if d.NeedsEntropy() && highest >= threshold && !slices.Contains(d.Reasons, ReasonTypeUnknown) {
		d.Reasons = append(slices.Clone(d.Reasons), ReasonTypeUnknown)
		d.Entropy, d.Threshold = highest, threshold
	}
	return d
}

// Signature is one thing the embedded search found.
type Signature struct {
	Offset int64  `json:"offset"`
	Size   int64  `json:"size"`
	Name   string `json:"name"` // binwalk's name, such as "zip" or "pe"
}

// magicAnswer is the body of the answer to /magic: the MIME type and the types it is built on, nearest first.
type magicAnswer struct {
	Type []string `json:"type"`
}

// modelAnswer is the body of the answer to /model.
type modelAnswer struct {
	Type  string  `json:"type"`
	Score float64 `json:"score"`
}
