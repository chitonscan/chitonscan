package pipeline

import (
	"slices"

	"github.com/chitonscan/chitonscan/internal/inspect"
)

// maxCautions is how many cautions a scan keeps; the rest are only counted.
const maxCautions = 100

// formatPartitionTable is the Format of a disc whose partition table cannot be read.
const formatPartitionTable = "partition table"

// Caution is one reason one file is flagged for, and what that rests on.
type Caution struct {
	Reason string `json:"reason"`
	// Corrected is a caution whose reason was corrected for this content: it is listed, and flags nothing.
	Corrected bool `json:"corrected,omitempty"`
	// Location is the path inside the artefact through nested archives, outermost first; empty for the artefact itself.
	Location []string `json:"location,omitempty"`
	// Magic, Model and Embedded are each method's answer for the file.
	Magic    string `json:"magic,omitempty"`
	Model    string `json:"model,omitempty"`
	Embedded string `json:"embedded,omitempty"`
	// Entropy and Threshold are what type_unknown rests on.
	Entropy   float64 `json:"entropy,omitempty"`
	Threshold float64 `json:"threshold,omitempty"`
	// Found, at Offset, is what embedded and polyglot rest on.
	Found  string `json:"found,omitempty"`
	Offset int64  `json:"offset,omitempty"`
	// Format is what nested_unopenable could not read.
	Format string `json:"format,omitempty"`
}

// cautionOf is the caution of the file at location, which the methods answered d for.
func cautionOf(reason string, d inspect.Detection, location []string) Caution {
	c := Caution{Reason: reason, Magic: d.Magic, Model: d.Model, Embedded: d.Embedded}
	c.Location = slices.Clone(location)
	var found *inspect.Signature
	switch reason {
	case inspect.ReasonTypeUnknown:
		c.Entropy, c.Threshold = d.Entropy, d.Threshold
	case inspect.ReasonEmbedded:
		found = d.Hidden
	case inspect.ReasonPolyglot:
		found = d.Second
	}
	if found != nil {
		c.Found, c.Offset = found.Name, found.Offset
	}
	return c
}

// cautionsOf is a caution for each reason the methods give for the file at location.
func cautionsOf(d inspect.Detection, location []string) []Caution {
	var out []Caution
	for _, reason := range d.Reasons {
		out = append(out, cautionOf(reason, d, location))
	}
	return out
}

// keep adds cautions to what is kept, and counts those there is no room for.
func (d *Detail) keep(cautions ...Caution) {
	n := min(len(cautions), maxCautions-len(d.Cautions))
	d.Cautions = append(slices.Clip(d.Cautions), cautions[:n]...)
	d.MoreCautions += len(cautions) - n
}

// Cautions are a scan's cautions: the first maxCautions, and how many there are.
type Cautions struct {
	Total int       `json:"total"`
	Items []Caution `json:"items"`
}
