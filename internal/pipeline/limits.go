package pipeline

import (
	"io"

	"github.com/chitonscan/chitonscan/internal/config"
)

// The archive limits, as a rejection names them.
const (
	limitDepth   = "depth"
	limitEntries = "entries"
	limitSize    = "size"
	limitRatio   = "ratio"
	limitOverlap = "overlap"
)

// bomb is an archive limit exceeded, which rejects the scan bomb_limit with the limit's name.
type bomb struct{ limit string }

func (b *bomb) Error() string { return "pipeline: archive limit exceeded: " + b.limit }

// limits counts what an artefact's archives hold, at every level, against the archive settings. The size and the ratio
// are of all that has been expanded, against the artefact's own size.
type limits struct {
	depth, entries    int
	size, ratioAfter  int64
	ratio             int
	artefact          int64
	counted, expanded int64 // entries, and their bytes
	probe             int64 // the ratio applies from the first byte as far as this
}

func newLimits(s config.Settings, artefact int64) *limits {
	return &limits{
		depth: s.ArchiveDepth, entries: s.ArchiveEntries, size: int64(s.ArchiveSize),
		ratio: s.ArchiveRatio, ratioAfter: int64(s.ArchiveRatioAfter), artefact: max(artefact, 1),
	}
}

// open checks that an archive may be opened at this depth; the artefact itself is at depth 1.
func (l *limits) open(depth int) error {
	if depth > l.depth {
		return &bomb{limitDepth}
	}
	return nil
}

// entry counts an entry.
func (l *limits) entry() error {
	l.counted++
	if l.counted > int64(l.entries) {
		return &bomb{limitEntries}
	}
	return nil
}

// add counts n expanded bytes. n may be a size a directory declares, so the sum is not allowed to wrap.
func (l *limits) add(n int64) error {
	if n < 0 || n > l.size-l.expanded {
		return &bomb{limitSize}
	}
	l.expanded += n
	// Divided, not multiplied, so that nothing wraps.
	if (l.expanded > l.ratioAfter || l.expanded <= l.probe) && (l.expanded-1)/l.artefact >= int64(l.ratio) {
		return &bomb{limitRatio}
	}
	return nil
}

// count counts the bytes read through r as expanded, and fails with the limit passed.
func (l *limits) count(r io.Reader) io.Reader { return &counted{r, l} }

type counted struct {
	r io.Reader
	l *limits
}

func (c *counted) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if over := c.l.add(int64(n)); over != nil {
		return n, over
	}
	return n, err
}
