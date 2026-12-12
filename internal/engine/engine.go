// Package engine is the worker's side of clamd: four commands over a Unix socket, one connection each, bounded by a
// semaphore. See docs/lld/engine.md in chitonscan-design. It depends on obs only and uses the standard library.
package engine

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/chitonscan/chitonscan/internal/obs"
)

// chunkSize is the size of the writes of a stream to clamd.
const chunkSize = 1 << 20

var (
	// ErrSizeLimit is a stream clamd refused because it passed StreamMaxLength.
	ErrSizeLimit = errors.New("engine: stream larger than StreamMaxLength")
	// ErrNoSlot is a call whose ctx ended while it waited for a slot; the error wraps ctx's too. It is no sign that
	// clamd is down.
	ErrNoSlot = errors.New("engine: no free slot")
)

// Engine reaches the clamd listening on a Unix socket.
type Engine struct {
	socket  string
	slots   chan struct{} // a token for each open connection
	ceiling time.Duration // the longest wait for clamd's verdict on a stream it has whole
}

// New returns an Engine for the socket that has at most poolSize connections open at once, one for each command. A
// poolSize below 1 is taken as 1. ceiling, clamd's MaxScanTime and a margin, is the longest Scan waits for a verdict
// once clamd has the whole stream; a ceiling of 0 or less sets no limit.
func New(socket string, poolSize int, ceiling time.Duration) *Engine {
	return &Engine{socket: socket, slots: make(chan struct{}, max(poolSize, 1)), ceiling: ceiling}
}

// Reply is clamd's verdict on a stream.
type Reply struct {
	Clean     bool
	Signature string // e.g. "Win.Trojan.Agent-123456", "Heuristics.Encrypted.Zip", "PUA.Win.Tool.X"
}

// Version is what clamd reports of itself.
type Version struct {
	Engine    string    // "1.5.1"
	Signature string    // "daily-27480"; empty when clamd reports none
	BuiltAt   time.Time // UTC; zero when clamd reports none
}

// Scan streams r to clamd and returns its verdict. A stream past clamd's StreamMaxLength is ErrSizeLimit. r is read to
// its end, or until it fails: then the connection is closed, so clamd drops the scan, and r's error is returned. A
// reader that is blocked does not see ctx; the caller's reader ends when ctx does.
//
// Once the stream's end is being written, clamd scans what it has whatever this side does, so Scan holds its slot
// until clamd replies, up to the ceiling, even when ctx ends: it then returns ctx's error.
func (e *Engine) Scan(ctx context.Context, r io.Reader) (Reply, error) {
	reply, err := e.call(ctx, "INSTREAM", func(w io.Writer) error { return stream(w, r) })
	if err != nil {
		return Reply{}, err
	}
	switch {
	case reply == "stream: OK":
		return Reply{Clean: true}, nil
	case strings.HasPrefix(reply, "INSTREAM size limit exceeded"):
		return Reply{}, ErrSizeLimit
	case strings.HasPrefix(reply, "stream: ") && strings.HasSuffix(reply, " FOUND"):
		return Reply{Signature: strings.TrimSuffix(strings.TrimPrefix(reply, "stream: "), " FOUND")}, nil
	}
	return Reply{}, fmt.Errorf("engine: clamd replied %q", reply)
}

// Ping is nil when clamd answers.
func (e *Engine) Ping(ctx context.Context) error {
	reply, err := e.call(ctx, "PING", nil)
	if err != nil {
		return err
	}
	if reply != "PONG" {
		return fmt.Errorf("engine: clamd replied %q to PING", reply)
	}
	return nil
}

// Version asks clamd for its versions. With no signature version to report, because no daily database is loaded, the
// result has an empty Signature and a zero BuiltAt, and no error.
func (e *Engine) Version(ctx context.Context) (Version, error) {
	reply, err := e.call(ctx, "VERSION", nil)
	if err != nil {
		return Version{}, err
	}
	return parseVersion(reply)
}

// Reload asks clamd to load its signatures again.
func (e *Engine) Reload(ctx context.Context) error {
	reply, err := e.call(ctx, "RELOAD", nil)
	if err != nil {
		return err
	}
	if reply != "RELOADING" {
		return fmt.Errorf("engine: clamd replied %q to RELOAD", reply)
	}
	return nil
}

// parseVersion reads "ClamAV 1.5.1/27480/Tue Dec  8 09:30:00 2026", or just "ClamAV 1.5.1". clamd gives the build
// time without a zone: it is read as UTC.
func parseVersion(reply string) (Version, error) {
	parts := strings.Split(reply, "/")
	engine, ok := strings.CutPrefix(parts[0], "ClamAV ")
	if !ok || engine == "" || len(parts) == 2 || len(parts) > 3 {
		return Version{}, fmt.Errorf("engine: clamd replied %q to VERSION", reply)
	}
	v := Version{Engine: engine}
	if len(parts) == 3 {
		built, err := time.Parse("Mon Jan _2 15:04:05 2006", parts[2])
		if err != nil || parts[1] == "" {
			return Version{}, fmt.Errorf("engine: clamd replied %q to VERSION", reply)
		}
		v.Signature, v.BuiltAt = "daily-"+parts[1], built
	}
	return v, nil
}

// sourceError is a failure of the reader being streamed, which is not clamd's.
type sourceError struct{ err error }

func (e *sourceError) Error() string { return e.err.Error() }
func (e *sourceError) Unwrap() error { return e.err }

// ceilingError is clamd not replying within the ceiling to a stream it has whole.
type ceilingError struct{ err error }

func (e *ceilingError) Error() string { return "no verdict within the ceiling: " + e.err.Error() }
func (e *ceilingError) Unwrap() error { return e.err }

// call runs one command: it waits for a slot, exchanges the command and returns clamd's reply. It reports to obs the
// errors that are clamd's own: those of the socket and reaching the ceiling, and not a failing source reader, a
// cancelled ctx or a deadline that passed while waiting or during the call, which obs would take for clamd being down.
func (e *Engine) call(ctx context.Context, name string, send func(io.Writer) error) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("engine: %s: %w", name, err)
	}
	select {
	case e.slots <- struct{}{}:
		defer func() { <-e.slots }()
	case <-ctx.Done():
		return "", fmt.Errorf("engine: %s: %w: %w", name, ErrNoSlot, ctx.Err())
	}
	reply, err := e.exchange(ctx, name, send)
	var src *sourceError
	var ceil *ceilingError
	switch {
	case err == nil:
		obs.Observe("clamd", nil)
		if ctx.Err() != nil {
			return "", fmt.Errorf("engine: %s: %w", name, ctx.Err())
		}
		return reply, nil
	case errors.As(err, &ceil):
		obs.Observe("clamd", err)
		return "", fmt.Errorf("engine: %s: %w", name, err)
	case ctx.Err() != nil:
		return "", fmt.Errorf("engine: %s: %w", name, ctx.Err())
	case errors.As(err, &src):
		return "", fmt.Errorf("engine: reading the stream: %w", src.err)
	}
	obs.Observe("clamd", err)
	return "", fmt.Errorf("engine: %s: %w", name, err)
}

// exchange sends the command, then what send writes, and reads the reply. A reply that clamd sent is returned even
// when writing failed: clamd answers a stream it refuses and closes the connection while the stream is still being
// written. Cancelling ctx closes the connection, until a stream's end is written: from then on clamd scans whatever
// happens, so the connection stays open, keeping the slot, until clamd replies or the ceiling passes.
func (e *Engine) exchange(ctx context.Context, name string, send func(io.Writer) error) (string, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", e.socket)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	_, werr := io.WriteString(conn, "z"+name+"\x00")
	if werr == nil && send != nil {
		werr = send(conn)
	}
	var src *sourceError
	if errors.As(werr, &src) {
		return "", werr // closing the connection, with no end to the stream, makes clamd drop the scan
	}
	held := false
	if werr == nil && send != nil {
		if !stop() {
			return "", ctx.Err() // cancelled first: the connection is closed, and clamd drops the scan
		}
		held = true
		if e.ceiling > 0 {
			_ = conn.SetDeadline(time.Now().Add(e.ceiling))
		}
		_, werr = conn.Write([]byte{0, 0, 0, 0})
	}
	reply, rerr := readReply(conn)
	if rerr == nil {
		return reply, nil
	}
	if held && errors.Is(rerr, os.ErrDeadlineExceeded) {
		return "", &ceilingError{rerr}
	}
	if werr != nil {
		return "", werr
	}
	return "", rerr
}

// readReply reads one null-terminated line.
func readReply(r io.Reader) (string, error) {
	line, err := bufio.NewReaderSize(r, 4096).ReadSlice(0)
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return "", err
	}
	return string(line[:len(line)-1]), nil
}

// stream writes r as clamd's INSTREAM wants it: chunks of up to chunkSize, each after its length as four bytes, big
// endian. The length of zero that ends it is exchange's to write. Each chunk is filled, so the framing does not depend
// on how r splits its reads. A failure of r is a *sourceError; any other is a failure to write.
func stream(w io.Writer, r io.Reader) error {
	buf := make([]byte, 4+chunkSize)
	for done := false; !done; {
		var n int
		var err error
		n, done, err = fill(r, buf[4:])
		if err != nil {
			return &sourceError{err}
		}
		if n > 0 {
			binary.BigEndian.PutUint32(buf, uint32(n)) //nolint:gosec // n <= chunkSize
			if _, err := w.Write(buf[:4+n]); err != nil {
				return err
			}
		}
	}
	return nil
}

// fill reads from r until p is full or r ends. Only io.EOF itself is the end: io.ReadFull would take the
// io.ErrUnexpectedEOF of a truncated source for one, and a file cut short would be scanned as if whole.
func fill(r io.Reader, p []byte) (n int, done bool, err error) {
	for n < len(p) {
		m, err := r.Read(p[n:])
		n += m
		if err == io.EOF { //nolint:errorlint // the io.Reader contract: the end is io.EOF itself, not a wrapped one
			return n, true, nil
		}
		if err != nil {
			return n, false, err
		}
	}
	return n, false, nil
}
