package pipeline

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// A RAR is opened only when the operator has set CHITOND_RAR_COMMAND, and ChitonScan ships no RAR tooling: the command is
// given the archive as a file and writes its entries to standard output as a tar stream, which is walked like any other tar.

var errRarCommand = fmt.Errorf("%w: the RAR command", errBundleFail)

// nestedRar opens a RAR that is an entry of an archive. It is copied aside to the scratch directory, bounded by the largest
// file however deep the nesting; one that would not fit in what is left is scanned like any other entry, and reported as
// not opened.
func (w *walker) nestedRar(ctx context.Context, rd io.Reader, path string, size int64, depth int) (*hit, error) {
	if depth+1 > w.cfg.ArchiveDepth {
		return nil, limitErr{limDepth}
	}
	room := w.cfg.MaxFileBytes - w.tmpBytes
	if size > room || size <= 0 {
		w.rar = true
		return w.leaf(ctx, rd, path, size)
	}
	tmp, n, err := w.copyAside(ctx, rd, room+1)
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp)
	if n > room {
		f, oerr := os.Open(tmp)
		if oerr != nil {
			return nil, errNoScratch
		}
		defer f.Close()
		w.rar = true
		return w.leaf(ctx, io.MultiReader(io.NewSectionReader(f, 0, n), rd), path, -1)
	}
	w.tmpBytes += n
	defer func() { w.tmpBytes -= n }()
	return w.runRar(ctx, tmp, path, depth+1)
}

// rarArchive opens the artefact itself as a RAR: from the staged file, which is its own scratch file, or, for a stream, from a copy
// written to the scratch directory, which is deleted when the walk ends.
func (w *walker) rarArchive(ctx context.Context, s walkSrc, name string) (*hit, error) {
	if f, ok := s.ra.(*os.File); ok {
		return w.runRar(ctx, f.Name(), name, 1)
	}
	tmp, _, err := w.copyAside(ctx, s.rd, w.cfg.MaxTotalBytes+1)
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp)
	return w.runRar(ctx, tmp, name, 1)
}

// copyAside writes up to limit bytes of rd to a new file in the scratch directory, never under a name of the archive's.
func (w *walker) copyAside(ctx context.Context, rd io.Reader, limit int64) (string, int64, error) {
	tmp, err := os.CreateTemp(w.cfg.WorkDir, "rar-"+w.r.job.Key+"-")
	if err != nil {
		return "", 0, errNoScratch
	}
	n, err := io.Copy(tmp, io.LimitReader(rd, limit))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		if errors.Is(err, syscall.ENOSPC) {
			return "", n, errNoScratch
		}
		if w.readErr != nil {
			return "", n, w.readFailure(ctx, w.readErr)
		}
		return "", n, w.readFailure(ctx, err)
	}
	return tmp.Name(), n, nil
}

// runRar runs the operator's command on file and walks the tar it writes. An exit status of CHITOND_RAR_ENCRYPTED_EXIT means the
// archive needs a password, and it is rejected as any encrypted archive is; any other failure, or a timeout, ends the
// archive failed. Everything the command writes counts against the same budgets as any decompressed stream.
func (w *walker) runRar(ctx context.Context, file, path string, depth int) (*hit, error) {
	if depth > w.cfg.ArchiveDepth {
		return nil, limitErr{limDepth}
	}
	argv := splitCommand(w.cfg.RarCommand)
	if len(argv) == 0 {
		return nil, errRarCommand
	}
	for i := range argv {
		argv[i] = strings.ReplaceAll(argv[i], "{file}", file)
	}
	cwd, err := os.MkdirTemp(w.cfg.WorkDir, "rar-cwd-")
	if err != nil {
		return nil, errNoScratch
	}
	defer os.RemoveAll(cwd)

	tctx, cancel := context.WithTimeout(ctx, w.cfg.RarTimeout)
	defer cancel()
	cmd, out, err := startIsolated(tctx, argv, cwd, w.r.p.Log)
	if err != nil {
		return nil, errRarCommand
	}
	h, werr := w.stream(ctx, &inflateReader{w: w, ctx: ctx, r: out}, kindTar, path, depth+1)
	if h != nil || werr != nil {
		cancel() // the walk is over: the command is not wanted any more
		_ = cmd.Wait()
		if werr != nil && tctx.Err() != nil && ctx.Err() == nil {
			return nil, errRarCommand // its time was up
		}
		return h, werr
	}
	_, derr := io.Copy(io.Discard, &inflateReader{w: w, ctx: ctx, r: out})
	if derr != nil {
		cancel()
		_ = cmd.Wait()
		return nil, w.readFailure(ctx, derr)
	}
	switch err := cmd.Wait(); {
	case err == nil:
		return nil, nil
	case tctx.Err() != nil && ctx.Err() == nil:
		return nil, errRarCommand // its time was up
	case ctx.Err() != nil:
		return nil, w.tick(ctx)
	default:
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == w.cfg.RarEncryptedExit {
			if !w.firstEncrypted(ctx) {
				return nil, rejectErr{path: path}
			}
			w.skipEncrypted(path) // accepted on record: nothing of it can be read
			return nil, nil
		}
		return nil, errRarCommand
	}
}

// splitCommand splits a command line into its words, without a shell: words are separated by white space, and single or double quotes
// keep white space inside a word. Nothing else is interpreted.
func splitCommand(s string) []string {
	var (
		words []string
		cur   strings.Builder
		quote rune
		in    bool
	)
	for _, c := range s {
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				cur.WriteRune(c)
			}
		case c == '\'' || c == '"':
			quote, in = c, true
		case c == ' ' || c == '\t' || c == '\n':
			if in {
				words = append(words, cur.String())
				cur.Reset()
				in = false
			}
		default:
			cur.WriteRune(c)
			in = true
		}
	}
	if in {
		words = append(words, cur.String())
	}
	return words
}

// rarWait is how long a killed command is given to go before its output is given up on.
const rarWait = 5 * time.Second
