package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"syscall"

	"github.com/chitonscan/chitonscan/internal/config"
)

const (
	dirMode  = 0o750
	fileMode = 0o640
)

// openVolume opens the location's directory as a root. A volume that is not mounted is the location being unavailable.
func openVolume(loc config.Location) (*os.Root, error) {
	root, err := os.OpenRoot(loc.Path)
	if err != nil {
		return nil, unavailable(err)
	}
	return root, nil
}

// tempName is a name in dir that nothing else uses.
func tempName(dir string) (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return path.Join(dir, ".chitonscan-"+hex.EncodeToString(b[:])+".tmp"), nil
}

// syncDir flushes a directory, so a link or a removal in it is not lost.
func syncDir(root *os.Root, dir string) error {
	d, err := root.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// deliverVolume writes the working copy under name: to a temporary name in the target directory, flushed, checked
// against the scan's size and SHA-256, and put in place with a link, which never replaces a file.
func (l *Locations) deliverVolume(ctx context.Context, src Source, loc config.Location, name string, h Hashes) error {
	if err := ValidPath(name); err != nil {
		return fail(ReasonStorageUnavailable, err)
	}
	root, err := openVolume(loc)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return writeFile(ctx, root, name, fileMode, false, h, func(w io.Writer) error {
		body, err := src(ctx)
		if err != nil {
			return unavailable(err)
		}
		defer func() { _ = body.Close() }()
		if _, err := io.Copy(w, body); err != nil {
			return unavailable(err)
		}
		return nil
	})
}

// writeFile puts what fill writes at name, never over a file. h is what it must hash and measure as; a zero Hashes is
// no check. The file is made with mode, less the process's umask, or with exactly mode when exact is set.
func writeFile(ctx context.Context, root *os.Root, name string, mode os.FileMode, exact bool, h Hashes,
	fill func(io.Writer) error) error {
	dir := path.Dir(name)
	if dir != "." {
		if err := root.MkdirAll(dir, dirMode); err != nil {
			return unavailable(err)
		}
	}
	// An existing destination is an earlier attempt that got there, or another file.
	if done, err := sameFile(root, name, h); done || err != nil {
		return err
	}
	tmp, err := tempName(dir)
	if err != nil {
		return unavailable(err)
	}
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return unavailable(err)
	}
	if exact {
		if err := f.Chmod(mode); err != nil {
			_ = f.Close()
			_ = root.Remove(tmp)
			return unavailable(err)
		}
	}
	cleaned := false
	cleanup := func() {
		if !cleaned {
			_ = f.Close()
			_ = root.Remove(tmp)
		}
	}
	defer cleanup()
	sum := sha256.New()
	var n countWriter
	if err := fill(io.MultiWriter(f, sum, &n)); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return unavailable(err)
	}
	if err := f.Sync(); err != nil {
		return unavailable(err)
	}
	if err := f.Close(); err != nil {
		cleaned = true
		_ = root.Remove(tmp)
		return unavailable(err)
	}
	if h.SHA256 != "" && (int64(n) != h.Size || hex.EncodeToString(sum.Sum(nil)) != h.SHA256) {
		return fail(ReasonVerifyFailed, errors.New("what was written is not what the scan recorded"))
	}
	err = root.Link(tmp, name)
	switch {
	case err == nil:
	case errors.Is(err, fs.ErrExist):
		// Another attempt got there meanwhile.
		if done, err := sameFile(root, name, h); done || err != nil {
			return err
		}
		return fail(ReasonTargetExists, errors.New("a file is at the destination"))
	default:
		return unavailable(err)
	}
	if err := root.Remove(tmp); err != nil {
		return unavailable(err)
	}
	cleaned = true
	if err := syncDir(root, dir); err != nil {
		return unavailable(err)
	}
	return nil
}

type countWriter int64

func (c *countWriter) Write(p []byte) (int, error) { *c += countWriter(len(p)); return len(p), nil }

// sameFile looks at name. done is true when a file with h's size and SHA-256 is there; another file is target_exists;
// none is (false, nil). With no hashes, any file is target_exists.
func sameFile(root *os.Root, name string, h Hashes) (bool, error) {
	fi, err := root.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, unavailable(err)
	}
	exists := fail(ReasonTargetExists, errors.New("a file is at the destination"))
	if h.SHA256 == "" || !fi.Mode().IsRegular() || fi.Size() != h.Size {
		return false, exists
	}
	f, err := root.Open(name)
	if err != nil {
		return false, unavailable(err)
	}
	defer func() { _ = f.Close() }()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return false, unavailable(err)
	}
	if hex.EncodeToString(sum.Sum(nil)) != h.SHA256 {
		return false, exists
	}
	return true, nil
}

// fileReader reads a volume file, through the root, which each read opens again so that none is kept open between.
type fileReader struct {
	loc    config.Location
	path   string
	size   int64
	origin Origin // what the file was when it was found: what each open must still find
}

func (r fileReader) Size() int64 { return r.size }

func (r fileReader) open() (*os.File, error) {
	root, err := openVolume(r.loc)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(r.path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("%w: %w", ErrGone, err)
	case err != nil:
		return nil, unavailable(err)
	}
	// Root.Open follows links inside the root, so the path may name another file than the one that was scanned, or
	// the same one only for a moment: what was opened must be the recorded file.
	fi, err := f.Stat()
	switch {
	case err != nil:
		_ = f.Close()
		return nil, unavailable(err)
	case !fi.Mode().IsRegular() || fi.Size() != r.origin.Size || fi.ModTime().UnixNano() != r.origin.ModTime ||
		inode(fi) != r.origin.Inode:
		_ = f.Close()
		return nil, fmt.Errorf("%w: the file is not the one that was scanned", ErrGone)
	}
	return f, nil
}

func (r fileReader) Open(context.Context) (io.ReadCloser, error) {
	f, err := r.open()
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (r fileReader) OpenRange(_ context.Context, off, n int64) (io.ReadCloser, error) {
	f, err := r.open()
	if err != nil {
		return nil, err
	}
	return sectionCloser{io.NewSectionReader(f, off, n), f}, nil
}

type sectionCloser struct {
	io.Reader
	f *os.File
}

func (s sectionCloser) Close() error { return s.f.Close() }

// inode is the file's inode, or 0 where the platform does not say.
func inode(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino) //nolint:unconvert // the field is 32 bits on some platforms
	}
	return 0
}

// originOf is the origin of a regular file: size, modified time and inode.
func originOf(fi fs.FileInfo) Origin {
	return Origin{Size: fi.Size(), ModTime: fi.ModTime().UnixNano(), Inode: inode(fi)}
}

// openVolumeFile finds the file and records its origin. Anything that is not a regular file, a symbolic link above
// all, is not read: placing a link would put something that was never scanned into an outcome directory.
func (l *Locations) openVolumeFile(loc config.Location, p string) (Reader, Origin, error) {
	root, err := openVolume(loc)
	if err != nil {
		return nil, Origin{}, err
	}
	defer func() { _ = root.Close() }()
	fi, err := root.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, Origin{}, fmt.Errorf("%w: %w", ErrGone, err)
	case err != nil:
		return nil, Origin{}, unavailable(err)
	case !fi.Mode().IsRegular():
		return nil, Origin{}, fmt.Errorf("%w: not a regular file", ErrGone)
	}
	o := originOf(fi)
	return fileReader{loc: loc, path: p, size: o.Size, origin: o}, o, nil
}

// sidecar is what is written beside a moved file: the fields the tags of an S3 object hold.
type sidecar struct {
	Outcome    string `json:"outcome"`
	Scan       string `json:"scan"`
	Signatures string `json:"signatures"`
	SHA256     string `json:"sha256"`
}

// moveVolume records the outcome of a file on a volume by linking it into the directory for its outcome and removing
// the original, if it is still the file that was scanned. A retry after a crash finds the link made and completes.
func (l *Locations) moveVolume(ctx context.Context, loc config.Location, p string, o Origin, r Outcome) error {
	dir := outcomeDir(loc, r.Result)
	if dir == "" {
		return fail(ReasonRecordFailed, fmt.Errorf("the location has no outcome path for %s", r.Result))
	}
	if err := ValidPath(dir); err != nil {
		return fail(ReasonRecordFailed, err)
	}
	root, err := openVolume(loc)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	dest := path.Join(dir, path.Base(p))

	src, err := root.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// Gone: a retry whose link was made and whose original was removed, or a file that went.
		if fi, derr := root.Lstat(dest); derr == nil && fi.Mode().IsRegular() && inode(fi) == o.Inode && o.Inode != 0 {
			return writeSidecar(ctx, root, dest, r)
		}
		return fail(ReasonOriginChanged, errors.New("the file is gone"))
	case err != nil:
		return unavailable(err)
	}
	// Checked again here, with Lstat: a path swapped for a link after the scan must not be linked.
	if !src.Mode().IsRegular() || src.Size() != o.Size || src.ModTime().UnixNano() != o.ModTime ||
		inode(src) != o.Inode {
		return fail(ReasonOriginChanged, errors.New("the file is not the one that was scanned"))
	}
	beforeLink()
	switch err := root.Link(p, dest); {
	case err == nil:
		// A path swapped after the check above is linked as it was then: a symbolic link, or another file. What was
		// linked must be the file that was scanned, or it is taken out of the outcome directory again.
		if fi, err := root.Lstat(dest); err != nil || !fi.Mode().IsRegular() || (o.Inode != 0 && inode(fi) != o.Inode) {
			_ = root.Remove(dest)
			return fail(ReasonOriginChanged, errors.New("the file was changed as it was moved"))
		}
	case errors.Is(err, fs.ErrExist):
		fi, derr := root.Lstat(dest)
		if derr != nil || !fi.Mode().IsRegular() || inode(fi) != o.Inode || o.Inode == 0 {
			return fail(ReasonTargetExists, errors.New("a file is at the outcome path"))
		}
	case errors.Is(err, fs.ErrNotExist):
		return unavailable(err) // the outcome directory is not there: the operator's to make, and the probe says so
	default:
		return fail(ReasonRecordFailed, err) // not the same filesystem, or no hard links
	}
	if err := writeSidecar(ctx, root, dest, r); err != nil {
		return err
	}
	if err := root.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return unavailable(err)
	}
	if err := syncDir(root, path.Dir(p)); err != nil {
		return unavailable(err)
	}
	return nil
}

// beforeLink is called between the check of a file and its link; a test swaps the path there.
var beforeLink = func() {}

// writeSidecar writes <dest>.chitonscan.json as a delivery writes a file; the same one already there is done. The
// record is readable by whoever can read the file it describes, and writable by its owner alone: the file's read bits
// for group and other are copied, its write bits never, so that a writable file does not make a writable verdict.
func writeSidecar(ctx context.Context, root *os.Root, dest string, r Outcome) error {
	b, err := json.Marshal(sidecar{Outcome: r.Result, Scan: r.ScanID, Signatures: r.Signatures, SHA256: r.SHA256})
	if err != nil {
		return fail(ReasonRecordFailed, err)
	}
	fi, err := root.Stat(dest)
	if err != nil {
		return unavailable(err)
	}
	sum := sha256.Sum256(b)
	return writeFile(ctx, root, dest+".chitonscan.json", recordMode(fi.Mode()), true,
		Hashes{SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b))},
		func(w io.Writer) error { _, err := io.Copy(w, bytes.NewReader(b)); return err })
}

// recordMode is the mode of a record: read and write for its owner, and read for group and other where the file it
// describes can be read by them.
func recordMode(file os.FileMode) os.FileMode { return 0o600 | file.Perm()&0o044 }

// outcomeDir is the location's directory for the result.
func outcomeDir(loc config.Location, result string) string {
	if loc.OutcomePaths == nil {
		return ""
	}
	switch result {
	case "clean":
		return loc.OutcomePaths.Clean
	case "pua":
		return loc.OutcomePaths.PUA
	case "infected":
		return loc.OutcomePaths.Infected
	case "unsure":
		return loc.OutcomePaths.Unsure
	}
	return ""
}

// probeVolume is whether the directory, and each outcome directory, is there.
func probeVolume(loc config.Location) bool {
	if fi, err := os.Stat(loc.Path); err != nil || !fi.IsDir() {
		return false
	}
	if loc.OutcomePaths == nil {
		return true
	}
	root, err := os.OpenRoot(loc.Path)
	if err != nil {
		return false
	}
	defer func() { _ = root.Close() }()
	op := loc.OutcomePaths
	for _, d := range []string{op.Clean, op.PUA, op.Infected, op.Unsure} {
		if d == "" {
			continue
		}
		if fi, err := root.Stat(d); err != nil || !fi.IsDir() {
			return false
		}
	}
	return true
}
