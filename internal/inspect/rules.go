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
		return "", nil
	case disagree:
		return first, []string{ReasonTypeDisagreement}
	}
	return agreed, nil
}

// inspectFound gives what, among what was found inside an artefact of type t and length size, makes it embedded and
// polyglot: the one at the lowest offset of each, or nil.
func inspectFound(t string, size int64, found []Signature) (embedded, polyglot *Signature) {
	holder := slices.ContainsFunc(holders, func(h string) bool { return IsA(t, h) })
	earlier := func(s Signature, than *Signature) *Signature {
		if than == nil || s.Offset < than.Offset {
			return &s
		}
		return than
	}
	for _, s := range found {
		if s.Offset <= 0 {
			continue
		}
		if flagged[s.Name] && !holder {
			embedded = earlier(s, embedded)
		}
		if sized[s.Name] && s.Offset+s.Size == size {
			polyglot = earlier(s, polyglot)
		}
	}
	return embedded, polyglot
}
