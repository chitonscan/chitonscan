package main

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// summary counts the files by how they ended.
type summary struct {
	files, clean, infected, pua, rejected, errors int
}

// report prints a file's line, in clamscan's form, and counts it.
func (s *summary) report(w io.Writer, path string, r *ScanResult, err error) {
	s.files++
	text, word := "", "ERROR"
	var outcome ScanResultOutcome
	switch {
	case err != nil:
		text = err.Error()
	case r.Outcome == nil:
		text = "the server gave no outcome"
	default:
		outcome = *r.Outcome
		text = "the server gave an unknown outcome: " + string(outcome)
	}
	switch outcome {
	case ScanResultOutcomeClean:
		s.clean++
		text, word = "", "OK"
	case ScanResultOutcomeInfected:
		s.infected++
		text, word = signature(r.Findings, FindingKindMalware), "FOUND"
	case ScanResultOutcomePua:
		s.pua++
		text, word = signature(r.Findings, FindingKindPua), "FOUND"
	case ScanResultOutcomeRejected:
		s.rejected++
		text, word = reason(r), "REJECTED"
	case ScanResultOutcomeFailed:
		s.errors++
		text = reason(r)
	default:
		s.errors++
	}
	if text != "" {
		text += " "
	}
	_, _ = fmt.Fprintf(w, "%s: %s%s\n", clean(path), clean(text), word)
}

// signature is that of the first finding of the outcome's kind.
func signature(findings []Finding, kind FindingKind) string {
	if i := slices.IndexFunc(findings, func(f Finding) bool { return f.Kind == kind }); i >= 0 {
		return findings[i].Signature
	}
	return "unknown"
}

func reason(r *ScanResult) string {
	if r.Reason == nil {
		return "unknown"
	}
	return string(*r.Reason)
}

func (s *summary) print(w io.Writer) {
	_, _ = fmt.Fprintf(w, `----------- SCAN SUMMARY -----------
Files: %d
Clean: %d
Infected: %d
PUA: %d
Rejected: %d
Errors: %d
`, s.files, s.clean, s.infected, s.pua, s.rejected, s.errors)
}

// exitCode is the first that any file gives of: infected, error, rejected and PUA.
func (s *summary) exitCode(puaOK bool) int {
	switch {
	case s.infected > 0:
		return exitInfected
	case s.errors > 0:
		return exitError
	case s.rejected > 0:
		return exitRejected
	case s.pua > 0 && !puaOK:
		return exitPUA
	}
	return exitClean
}

// clean replaces each control character, and each byte that is not UTF-8, with _, so that a name or a message cannot
// forge a line of output.
func clean(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 || unicode.IsControl(r) {
			r = '_'
		}
		b.WriteRune(r)
		i += size
	}
	return b.String()
}
