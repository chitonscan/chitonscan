// Package blocklist is the administrators' hash lists: the worker's in-memory set, and the hash database that clamd
// loads them from. See docs/lld/blocklist.md in chitonscan-design.
package blocklist

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
)

// Unknown is the version clamd has loaded when it has named none. It is not 0, which is a set with no changes made.
const Unknown int64 = -1

// File is the name of the database in clamd's directory, and Previous of the copy kept to put back. Previous ends in
// an extension clamd does not load.
const (
	File     = "chitonscan-blocklist.hsb"
	Previous = "chitonscan-blocklist.prev"
)

// Entry is one hash of a list.
type Entry struct {
	List, SHA256 string // List is the name after "Blocklist."
	Size         int64  // -1 when the list gives none
}

var (
	listName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	hexHash  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ErrEntry is an entry that does not fit what a line of clamd's hash database allows.
var ErrEntry = errors.New("blocklist: entry does not fit the database format")

// Set is a version of the lists. It is not changed once made.
type Set struct {
	version int64
	byHash  map[string][]Entry // by hash, in list order
	sorted  []Entry
}

// NewSet returns the set of version, with the entries as they are given.
func NewSet(version int64, entries []Entry) *Set {
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b Entry) int {
		if c := compare(a.List, b.List); c != 0 {
			return c
		}
		if c := compare(a.SHA256, b.SHA256); c != 0 {
			return c
		}
		return compareSize(a.Size, b.Size)
	})
	s := &Set{version: version, byHash: make(map[string][]Entry, len(sorted)), sorted: sorted}
	for _, e := range sorted {
		s.byHash[e.SHA256] = append(s.byHash[e.SHA256], e)
	}
	return s
}

func compare(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func compareSize(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// Version is the version of the lists in the set.
func (s *Set) Version() int64 { return s.version }

// Len is the number of entries.
func (s *Set) Len() int { return len(s.sorted) }

// Lookup finds the artefact: an entry with a size matches only a file of that size, and one without matches any. A hash
// on more than one list gives the first list by name.
func (s *Set) Lookup(size int64, sha256 string) (list string, ok bool) {
	for _, e := range s.byHash[sha256] {
		if e.Size < 0 || e.Size == size {
			return e.List, true
		}
	}
	return "", false
}

// Marker is the text whose hash ends the file, and the name clamd reports for it.
func Marker(version int64) (text, name string) {
	v := strconv.FormatInt(version, 10)
	return "chitonscan-blocklist:" + v, "ChitonScan.BlocklistVersion." + v
}

// Bytes is the hash database: a line per entry, in list and hash order, and the marker last. Every field is checked, so
// nothing an administrator entered can break a line or add one.
func (s *Set) Bytes() ([]byte, error) {
	var b bytes.Buffer
	for _, e := range s.sorted {
		if !listName.MatchString(e.List) || !hexHash.MatchString(e.SHA256) || e.Size < -1 {
			return nil, fmt.Errorf("%w: list %q, hash %q, size %d", ErrEntry, e.List, e.SHA256, e.Size)
		}
		if e.Size < 0 {
			// An unknown size needs functionality level 73.
			fmt.Fprintf(&b, "%s:*:Blocklist.%s:73\n", e.SHA256, e.List)
		} else {
			fmt.Fprintf(&b, "%s:%d:Blocklist.%s\n", e.SHA256, e.Size, e.List)
		}
	}
	text, name := Marker(s.version)
	sum := sha256.Sum256([]byte(text))
	fmt.Fprintf(&b, "%s:%d:%s\n", hex.EncodeToString(sum[:]), len(text), name)
	return b.Bytes(), nil
}
