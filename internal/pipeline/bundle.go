package pipeline

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/chitonscan/chitonscan/internal/queue"
)

// The walk's bounds (system design: constants).
const (
	bundleBytes   = 256 << 20
	bundleEntries = 2000
	walkCheckMax  = 1 << 20
	walkBuffer    = 32 << 20
)

// locationRecord is the PAX record of a bundle's entry that holds its path inside the artefact, as JSON.
const locationRecord = "CHITONSCAN.location"

// partPayload is what a part covers, as its task carries it: a bundle, or a range of the artefact or of a part of its
// own.
type partPayload struct {
	// A range: of the artefact, or with Of of that part.
	Offset int64 `json:"offset"`
	Length int64 `json:"length,omitempty"`
	Of     *int  `json:"of,omitempty"`
	Bundle bool  `json:"bundle,omitempty"`
	// Nested holds nested archives, or one: an encrypted reply or a limit report on it is ignored.
	Nested   bool     `json:"nested,omitempty"`
	Location []string `json:"location,omitempty"` // of what a part of its own holds
	Type     string   `json:"type,omitempty"`     // of what a part of its own holds
	Size     int64    `json:"size,omitempty"`     // of the part of its own
	Disk     bool     `json:"disk,omitempty"`     // a chunk of a disk image or installer package that is walked too
}

func emitPart(emit func(queue.Part) error, n int, sha256 string, p partPayload) error {
	payload, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("pipeline: part %d: %w", n, err)
	}
	if err := emit(queue.Part{N: n, SHA256: sha256, Payload: payload}); err != nil {
		return fmt.Errorf("pipeline: queueing part %d: %w", n, err)
	}
	return nil
}

// stored is a part being written: what is written to w goes to the working store.
type stored struct {
	n    int
	w    *io.PipeWriter
	done chan struct{} // closed once the store has answered
	sha  string
	err  error
}

// finish ends the part and gives its hash.
func (s *stored) finish() (string, error) {
	_ = s.w.Close()
	<-s.done
	return s.sha, s.err
}

// abort gives the part up: nothing of it is kept.
func (s *stored) abort() {
	_ = s.w.CloseWithError(errors.New("pipeline: the walk ended"))
	<-s.done
}

// Write writes to the part; a failure is the store's, whatever the pipe says.
func (s *stored) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	if err != nil {
		<-s.done
		if s.err != nil {
			err = s.err
		}
	}
	return n, err
}

// bundle is one of a walk's two streams of entries: the files, or the nested archives.
type bundle struct {
	nested  bool
	part    *stored // nil when none is open
	tar     *tar.Writer
	bytes   int64
	entries int
}

// add starts an entry of size bytes, and returns where to write them. A bundle that cannot take it is closed first.
func (w *walker) add(b *bundle, location []string, size int64) (io.Writer, error) {
	if b.part != nil && (b.bytes+size > w.p.bundleBytes || b.entries == w.p.bundleEntries) {
		if err := w.close(b); err != nil {
			return nil, err
		}
	}
	if b.part == nil {
		b.part = w.newPart()
		b.tar, b.bytes, b.entries = tar.NewWriter(b.part), 0, 0
	}
	where, err := json.Marshal(location)
	if err != nil {
		return nil, fmt.Errorf("pipeline: a location: %w", err)
	}
	// The same entry gives the same header, so that a walk made again makes the same bundles.
	h := &tar.Header{Name: entryName(location), Size: size, Mode: 0o600, Format: tar.FormatPAX,
		PAXRecords: map[string]string{locationRecord: string(where)}}
	if err := b.tar.WriteHeader(h); err != nil {
		return nil, fmt.Errorf("pipeline: a bundle: %w", err)
	}
	b.bytes += size
	b.entries++
	return b.tar, nil
}

// entryName is an entry's name in a bundle: its own, so that clamd's signatures on names in containers still see it.
func entryName(location []string) string {
	name := ""
	if len(location) > 0 {
		name = path.Base(strings.ReplaceAll(location[len(location)-1], "\x00", ""))
	}
	name = strings.ToValidUTF8(name, "_")
	if name == "" || name == "." || name == "/" || name == ".." || len(name) > 255 {
		return "entry"
	}
	return name
}

// close ends an open bundle and queues it.
func (w *walker) close(b *bundle) error {
	if b.part == nil {
		return nil
	}
	part := b.part
	b.part = nil
	if err := b.tar.Close(); err != nil {
		part.abort()
		return fmt.Errorf("pipeline: a bundle: %w", err)
	}
	sha, err := part.finish()
	if err != nil {
		return err
	}
	return emitPart(w.emit, part.n, sha, partPayload{Bundle: true, Nested: b.nested})
}
