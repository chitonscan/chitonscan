package inspect

import "slices"

// magicType is the canonical type of the magic library's answer, its MIME types nearest first.
func magicType(chain []string) string {
	if slices.Contains(chain, "text/plain") {
		return textType
	}
	for _, m := range chain {
		if t, ok := magicTypes[m]; ok {
			return t
		}
	}
	return ""
}

// embeddedType is the embedded search's answer about the file itself: what it found at its start.
func embeddedType(found []Signature) string {
	for _, s := range found {
		if s.Offset == 0 {
			if t, ok := embeddedTypes[s.Name]; ok {
				return t
			}
		}
	}
	return ""
}

// agree combines the answers, given in the order magic, model, embedded search. An empty one is no answer. Answers
// agree when one is the other or a form of it, and the agreed type is the more specific. When two disagree, the type is
// the first answer given.
func agree(answers ...string) (string, []string) {
	var agreed, first string
	disagree := false
	for _, a := range answers {
		switch {
		case a == "":
		case first == "":
			first, agreed = a, a
		case IsA(a, agreed):
			agreed = a
		case !IsA(agreed, a):
			disagree = true
		}
	}
	switch {
	case first == "":
		return "", []string{ReasonTypeUnknown}
	case disagree:
		return first, []string{ReasonTypeDisagreement}
	}
	return agreed, nil
}

// inspectFound gives the reasons that what was found inside an artefact of type t and length size calls for.
func inspectFound(t string, size int64, found []Signature) []string {
	holder := slices.ContainsFunc(holders, func(h string) bool { return IsA(t, h) })
	var embedded, polyglot bool
	for _, s := range found {
		if s.Offset <= 0 {
			continue
		}
		if flagged[s.Name] && !holder {
			embedded = true
		}
		if sized[s.Name] && s.Offset+s.Size == size {
			polyglot = true
		}
	}
	var reasons []string
	if embedded {
		reasons = append(reasons, ReasonEmbedded)
	}
	if polyglot {
		reasons = append(reasons, ReasonPolyglot)
	}
	return reasons
}
