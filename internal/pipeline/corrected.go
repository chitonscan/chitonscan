package pipeline

import (
	"slices"
	"strings"

	"github.com/chitonscan/chitonscan/internal/engine"
)

// Corrected is what an administrator accepted for an artefact's content: the signatures and caution reasons that no
// longer decide anything for it. The zero value accepts nothing.
type Corrected struct {
	Signatures []string `json:"signatures,omitempty"`
	Reasons    []string `json:"reasons,omitempty"`
}

// Any reports whether anything is corrected.
func (c Corrected) Any() bool { return len(c.Signatures) > 0 || len(c.Reasons) > 0 }

// names reports whether clamd's reply names a corrected signature, by the name a finding of it has.
func (c Corrected) names(reply engine.Reply) bool {
	name := reply.Signature
	if classify(reply) == classBlocklist {
		name = strings.TrimSuffix(name, ".UNOFFICIAL")
	}
	return !reply.Clean && slices.Contains(c.Signatures, name)
}

// mark sets Corrected on the findings of r whose signature is corrected, and leaves r infected or PUA only for the
// others.
func (c Corrected) mark(r *PartResult) {
	if len(c.Signatures) == 0 {
		return
	}
	r.Infected, r.PUA = false, false
	for i := range r.Detail.Findings {
		f := &r.Detail.Findings[i]
		f.Corrected = slices.Contains(c.Signatures, f.Signature)
		if !f.Corrected {
			r.Infected = r.Infected || f.Kind == KindMalware
			r.PUA = r.PUA || f.Kind == KindPUA
		}
	}
}
