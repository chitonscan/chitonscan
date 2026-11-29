package pipeline

import (
	"context"
	"errors"
	"hash/crc32"
	"io"

	"github.com/bodgit/sevenzip"
)

// sevenzip walks a 7z by random access. Like a zip, it is rejected at its first encrypted entry, before anything in it is
// expanded: the first byte of each stream of entries is read first, and an encrypted one says so.
func (w *walker) sevenzip(ctx context.Context, ra io.ReaderAt, size int64, path string, depth int) (*hit, error) {
	if depth > w.cfg.ArchiveDepth {
		return nil, limitErr{limDepth}
	}
	zr, err := sevenzip.NewReader(ra, size)
	if err != nil {
		if sevenEncrypted(err) { // the names themselves are encrypted
			if !w.firstEncrypted(ctx) {
				return nil, rejectErr{path: path}
			}
			w.skipEncrypted(path) // accepted on record: nothing of it can be read
			return nil, nil
		}
		return nil, limitErr{limFormat}
	}
	if len(zr.File) > w.cfg.ArchiveEntries {
		return nil, limitErr{limEntries}
	}
	encrypted := map[*sevenzip.File]bool{}
	seen := map[int]bool{}
	for _, f := range zr.File {
		if seen[f.Stream] || f.UncompressedSize == 0 {
			continue
		}
		seen[f.Stream] = true
		rc, err := f.Open()
		if err == nil {
			// Opening reads nothing; one byte does, and an encrypted stream says so then.
			var one [1]byte
			_, err = rc.Read(one[:])
			_ = rc.Close()
			if err == io.EOF {
				err = nil
			}
		}
		if err != nil {
			if sevenEncrypted(err) {
				if !w.firstEncrypted(ctx) {
					return nil, rejectErr{path: joinPath(path, f.Name)}
				}
				w.skipEncrypted(joinPath(path, f.Name))
				for _, g := range zr.File {
					if g.Stream == f.Stream {
						encrypted[g] = true
					}
				}
			}
			continue // anything else is met again, and counted, when the entry is read
		}
	}
	for _, f := range zr.File {
		if encrypted[f] {
			continue
		}
		if err := w.tick(ctx); err != nil {
			return nil, err
		}
		if err := w.count(len(f.Name)); err != nil {
			return nil, err
		}
		if !f.Mode().IsRegular() {
			continue // directories, links and the rest
		}
		rc, err := f.Open()
		if err != nil { // a method the extractor cannot open
			w.unread = true
			continue
		}
		h, err := w.content(ctx, &inflateReader{w: w, ctx: ctx, r: &crcReader{w: w, r: rc, want: f.CRC32, h: crc32.NewIEEE()}}, joinPath(path, f.Name), int64(f.UncompressedSize), depth)
		_ = rc.Close()
		if h != nil || err != nil {
			return h, err
		}
	}
	return nil, nil
}

// crcReader checks an entry against the checksum the archive states for it, when it states one. A 7z read without its password
// does not fail by itself when its data is stored, not compressed: it decrypts to noise. The noise is not scanned as the entry
// and reported clean; the entry could not be read.
type crcReader struct {
	w    *walker
	r    io.Reader
	want uint32
	h    interface {
		io.Writer
		Sum32() uint32
	}
}

func (c *crcReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.h.Write(p[:n])
	if err == io.EOF && c.want != 0 && c.h.Sum32() != c.want {
		e := limitErr{limFormat}
		c.w.readErr = e
		return n, e
	}
	return n, err
}

// sevenEncrypted is whether the 7z reader says that encryption is why it failed.
func sevenEncrypted(err error) bool {
	var v sevenzip.ReadError
	if errors.As(err, &v) {
		return v.Encrypted
	}
	var p *sevenzip.ReadError
	return errors.As(err, &p) && p.Encrypted
}
