package pipeline

import (
	"archive/zip"
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"sort"

	"github.com/bodgit/sevenzip"
)

// The bomb check (scan pipeline, step 5a). An archive within the largest file goes to the engine whole, and the engine opens it under
// its own limits, which do not protect the service: it has no expansion-ratio limit. So before the engine sees it, ChitonScan checks
// the archive's structure itself, with the walk's budgets. It is a check and not a scan: it is the walker, with nothing sent to the
// engine, and the artefact the engine scans afterwards is the one that was staged, unchanged.
//
// A zip's or a 7z's directory is read, and no file in it is decompressed: the sizes its entries declare are summed against the size
// and ratio budgets, its entries counted, and entries whose data overlap refused. An entry that is itself an archive is opened and
// checked the same way, one level deeper. A tar or a compressed stream has no directory: it is decompressed until CHITOND_BOMB_PROBE
// bytes have expanded, with the ratio applied from the first byte to what has expanded over what has been read. Everything the check
// decompresses counts against CHITOND_BOMB_PROBE, so the check costs no more than that, whatever it is given.
//
// The check is best effort. A budget exceeded is a bomb; anything else it meets (damage, encryption, a format it cannot read) is left to
// the engine, which judges the archive as it always has.

// errCheckDone ends the check early without a finding: the probe has expanded as much as it may, or the check met what only the engine
// can judge.
var errCheckDone = errors.New("bomb check: done")

// checkState is what the check keeps while it walks.
type checkState struct {
	declared int64 // the sizes the entries declare, summed
	// read, for a stream, is how many bytes of the artefact have been read, which the ratio is measured against from the first byte.
	read func() int64
	// limit is how much the check may expand: CHITOND_BOMB_PROBE, or none when it is 0.
	limit int64
	// overDeclared is set when an archive inside held more than its entry declared, which is a bomb's trick.
	overDeclared bool
}

// bombChecked is whether an artefact of this kind is checked before the engine opens it. A zstd is walked by the extractor at any size;
// a RAR's structure is read by nothing in ChitonScan, and is left to the engine.
func bombChecked(k akind) bool {
	switch k {
	case kindZip, kind7z, kindTar, kindGzip, kindXz, kindBzip2:
		return true
	}
	return false
}

// bombCheck checks the staged artefact f for a decompression bomb. It returns the budget exceeded, or nil when the artefact may go to the
// engine; ok is false when the job's context ended during the check.
func (r *run) bombCheck(ctx context.Context, f *os.File, kind akind) (le *limitErr, ok bool) {
	cfg := r.p.Cfg
	size := r.res.Size
	c := &checkState{limit: cfg.BombProbe}
	w := &walker{r: r, cfg: cfg, check: c, packedFn: func() int64 { return size }}
	defer w.release()
	var err error
	switch {
	case kind.randomAccess():
		_, err = w.randomAccess(ctx, f, kind, size, r.job.Name, 1)
	case cfg.BombProbe == 0:
		return nil, true // the probe of streams is off
	default:
		cr := &countingReader{r: io.NewSectionReader(f, 0, size)}
		c.read = func() int64 { return cr.n }
		_, err = w.stream(ctx, bufio.NewReaderSize(cr, sniffLen), kind, r.job.Name, 1)
	}
	if ctx.Err() != nil {
		return nil, false
	}
	if e, bomb := c.verdict(err); bomb {
		return &e, true
	}
	return nil, true
}

// verdict is whether the check's error is a bomb: a budget exceeded, or an archive inside that held more than it declared.
func (c *checkState) verdict(err error) (limitErr, bool) {
	var le limitErr
	if !errors.As(err, &le) {
		return limitErr{}, false
	}
	switch le.name {
	case limDepth, limEntries, limSize, limRatio:
		return le, true
	case limFormat:
		return le, c.overDeclared
	}
	return limitErr{}, false
}

// declare adds the size an entry declares to the total, against the size budget and, past the ratio's onset, the ratio budget.
func (c *checkState) declare(w *walker, n int64) error {
	if n <= 0 {
		return nil
	}
	c.declared += n
	switch {
	case c.declared > w.cfg.ArchiveSize:
		return limitErr{limSize}
	case c.declared > w.cfg.ArchiveRatioAfter && c.declared/max(w.packedBytes(), 1) > int64(w.cfg.ArchiveRatio):
		return limitErr{limRatio}
	}
	return nil
}

// probe is the check's bound on what it decompresses, and, for a stream, the ratio from the first byte.
func (c *checkState) probe(w *walker) error {
	if c.read != nil && w.inflated/max(c.read(), 1) > int64(w.cfg.ArchiveRatio) {
		return limitErr{limRatio}
	}
	if c.limit > 0 && w.inflated > c.limit {
		return errCheckDone
	}
	return nil
}

// leaf is an entry that is not an archive. One whose size was declared was counted already, and is not read. One whose size is not
// known (what a gzip holds) is read, through the probe, to its end or the probe's.
func (c *checkState) leaf(rd io.Reader, size int64) error {
	if size >= 0 {
		return nil
	}
	_, err := io.Copy(io.Discard, rd)
	return err
}

// zipDirectory checks a zip's directory: every entry counted, every declared size summed, and no two entries' data overlapping.
func (c *checkState) zipDirectory(w *walker, zr *zip.Reader) error {
	type span struct{ from, to int64 }
	var spans []span
	for _, f := range zr.File {
		if err := w.count(len(f.Name)); err != nil {
			return err
		}
		if err := c.declare(w, int64(f.UncompressedSize64)); err != nil {
			return err
		}
		if f.CompressedSize64 == 0 {
			continue
		}
		if off, err := f.DataOffset(); err == nil {
			spans = append(spans, span{off, off + int64(f.CompressedSize64)})
		}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].from < spans[j].from })
	for i := 1; i < len(spans); i++ {
		if spans[i].from < spans[i-1].to {
			return limitErr{limRatio} // one compressed stream read as many entries: each would count its expanded bytes in full
		}
	}
	return nil
}

// sevenDirectory checks a 7z's directory: every entry counted and every declared size summed.
func (c *checkState) sevenDirectory(w *walker, zr *sevenzip.Reader) error {
	for _, f := range zr.File {
		if err := w.count(len(f.Name)); err != nil {
			return err
		}
		if err := c.declare(w, int64(f.UncompressedSize)); err != nil {
			return err
		}
	}
	return nil
}

// countingReader counts what is read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
