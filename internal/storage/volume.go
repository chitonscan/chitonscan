package storage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"

	"github.com/chitonscan/chitonscan/internal/config"
)

const (
	dirMode  = 0o750
	fileMode = 0o640
)

// openVolume opens the directory as a root. A volume that is not mounted is the storage being unavailable.
func openVolume(dir string) (*os.Root, error) {
	root, err := os.OpenRoot(dir)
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

// errTaken is another file at a destination.
var errTaken = errors.New("another file is at the destination")

// moveVolume writes the working copy under the first of the names that is free, or has it already: to a temporary name
// in the target directory, flushed, checked against the scan's size and SHA-256, and put in place with a link, which
// never replaces a file.
func moveVolume(ctx context.Context, src Source, to config.Storage, candidates []string, h Hashes) (At, error) {
	root, err := openVolume(to.Path)
	if err != nil {
		return At{}, err
	}
	defer func() { _ = root.Close() }()
	for _, name := range candidates {
		err := writeFile(ctx, root, name, h, func(w io.Writer) error {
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
		switch {
		case err == nil:
			return At{Path: to.Path, Name: name}, nil
		case !errors.Is(err, errTaken):
			return At{}, err
		}
	}
	return At{}, fail(ReasonVerifyFailed, errTaken)
}

// deleteVolume removes a file through the root; one already gone is deleted.
func deleteVolume(at At) error {
	root, err := openVolume(at.Path)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := root.Remove(at.Name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return unavailable(err)
	}
	return nil
}

// unchangedVolume is nil when the file at at still has h's size and SHA-256, or is gone.
func unchangedVolume(at At, h Hashes) error {
	root, err := openVolume(at.Path)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if _, err := sameFile(root, at.Name, h); errors.Is(err, errTaken) {
		return fail(ReasonOriginChanged, err)
	} else if err != nil {
		return err
	}
	return nil
}

// probeVolume is whether the directory is there.
func probeVolume(s config.Storage) bool {
	fi, err := os.Stat(s.Path)
	return err == nil && fi.IsDir()
}

// writeFile puts what fill writes at name, never over a file. h is what it must hash and measure as.
func writeFile(ctx context.Context, root *os.Root, name string, h Hashes, fill func(io.Writer) error) error {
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
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode)
	if err != nil {
		return unavailable(err)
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
	if int64(n) != h.Size || hex.EncodeToString(sum.Sum(nil)) != h.SHA256 {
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
		return errTaken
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

// sameFile looks at name. done is true when a file with h's size and SHA-256 is there; another file is errTaken; none
// is (false, nil).
func sameFile(root *os.Root, name string, h Hashes) (bool, error) {
	fi, err := root.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, unavailable(err)
	}
	if !fi.Mode().IsRegular() || fi.Size() != h.Size {
		return false, errTaken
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
		return false, errTaken
	}
	return true, nil
}

// openFile opens a file kept on a volume, through the root.
func openFile(at At) (io.ReadCloser, error) {
	root, err := openVolume(at.Path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(at.Name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, ErrGone
	case err != nil:
		return nil, unavailable(err)
	}
	return f, nil
}
