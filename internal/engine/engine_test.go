package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/chitonscan/chitonscan/internal/obs"
)

// fake is a clamd on a Unix socket. Each connection reads one command and, for INSTREAM, its chunks; then handle
// answers.
type fake struct {
	socket string
	ln     net.Listener
	wg     sync.WaitGroup

	open, peak atomic.Int32 // connections not yet answered, and the most at once
	handle     func(c *conn)
	seen       chan *conn // each connection, once its command and chunks have been read
}

type conn struct {
	net.Conn
	command string
	chunks  []int    // the length of each chunk received
	sum     [32]byte // SHA-256 of the chunks' data
	ended   bool     // the zero-length chunk arrived
	readErr error    // how reading the chunks stopped, when they did not end
	done    func()   // counts the connection out of fake.open, once
}

func newFake(t *testing.T, handle func(c *conn)) *fake {
	t.Helper()
	f := &fake{socket: filepath.Join(t.TempDir(), "clamd.sock"), handle: handle, seen: make(chan *conn, 64)}
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "unix", f.socket)
	if err != nil {
		t.Fatal(err)
	}
	f.ln = ln
	f.wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.wg.Go(func() { f.serve(c) })
		}
	})
	t.Cleanup(func() { _ = ln.Close(); f.wg.Wait() })
	return f
}

func (f *fake) serve(nc net.Conn) {
	defer func() { _ = nc.Close() }()
	n := f.open.Add(1)
	done := sync.OnceFunc(func() { f.open.Add(-1) })
	defer done()
	for {
		p := f.peak.Load()
		if n <= p || f.peak.CompareAndSwap(p, n) {
			break
		}
	}
	c := &conn{Conn: nc, done: done}
	var cmd []byte
	b := make([]byte, 1)
	for {
		if _, err := io.ReadFull(nc, b); err != nil {
			return
		}
		if b[0] == 0 {
			break
		}
		cmd = append(cmd, b[0])
	}
	c.command = string(cmd)
	if c.command == "zINSTREAM" {
		c.readChunks()
	}
	f.seen <- c
	f.handle(c)
}

// readChunks reads INSTREAM's chunks up to the zero-length one.
func (c *conn) readChunks() {
	h := sha256.New()
	hdr := make([]byte, 4)
	for {
		if _, err := io.ReadFull(c, hdr); err != nil {
			c.readErr = err
			break
		}
		n := binary.BigEndian.Uint32(hdr)
		if n == 0 {
			c.ended = true
			break
		}
		c.chunks = append(c.chunks, int(n))
		if _, err := io.CopyN(h, c, int64(n)); err != nil {
			c.readErr = err
			break
		}
	}
	copy(c.sum[:], h.Sum(nil))
}

// reply answers, counting the connection out first: once it has the reply the Engine may free its slot and connect
// again, before this side has run on.
func (c *conn) reply(s string) {
	c.done()
	_, _ = io.WriteString(c, s+"\x00")
}

func replying(s string) func(*conn) { return func(c *conn) { c.reply(s) } }

// pieces gives r in reads of at most n bytes.
type pieces struct {
	r io.Reader
	n int
}

func (p pieces) Read(b []byte) (int, error) { return p.r.Read(b[:min(len(b), p.n)]) }

func TestFraming(t *testing.T) {
	const mib = 1 << 20
	for _, tc := range []struct {
		name string
		size int
		want []int
	}{
		{"empty", 0, nil},
		{"one byte", 1, []int{1}},
		{"one chunk", mib, []int{mib}},
		{"one chunk and a byte", mib + 1, []int{mib, 1}},
		{"three and a half", 3*mib + mib/2, []int{mib, mib, mib, mib / 2}},
	} {
		for _, readSize := range []int{7, 1000, 3 * mib} {
			t.Run(tc.name, func(t *testing.T) {
				f := newFake(t, replying("stream: OK"))
				body := make([]byte, tc.size)
				for i := range body {
					body[i] = byte(i * 7)
				}
				reply, err := New(f.socket, 1).Scan(t.Context(), pieces{bytes.NewReader(body), readSize})
				if err != nil || !reply.Clean {
					t.Fatalf("Scan: %+v, %v", reply, err)
				}
				got := <-f.seen
				if got.command != "zINSTREAM" || !got.ended {
					t.Errorf("command %q, ended %v", got.command, got.ended)
				}
				if !equal(got.chunks, tc.want) {
					t.Errorf("chunks %v, want %v (reads of %d bytes)", got.chunks, tc.want, readSize)
				}
				if got.sum != sha256.Sum256(body) {
					t.Error("the data clamd received is not the stream")
				}
			})
		}
	}
}

func equal(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestReplies(t *testing.T) {
	for _, tc := range []struct {
		reply string
		want  Reply
		err   string // a substring of the error, or "" for none
		is    error
	}{
		{reply: "stream: OK", want: Reply{Clean: true}},
		{reply: "stream: Win.Test.EICAR_HDB-1 FOUND", want: Reply{Signature: "Win.Test.EICAR_HDB-1"}},
		{reply: "stream: Heuristics.Encrypted.Zip FOUND", want: Reply{Signature: "Heuristics.Encrypted.Zip"}},
		{reply: "INSTREAM size limit exceeded. ERROR", is: ErrSizeLimit},
		{reply: "stream: Can't allocate memory ERROR", err: "Can't allocate memory ERROR"},
		{reply: "UNKNOWN COMMAND", err: "UNKNOWN COMMAND"},
		{reply: "", err: `replied ""`},
	} {
		t.Run(tc.reply, func(t *testing.T) {
			f := newFake(t, replying(tc.reply))
			got, err := New(f.socket, 1).Scan(t.Context(), bytes.NewReader([]byte("x")))
			switch {
			case tc.is != nil && !errors.Is(err, tc.is):
				t.Errorf("error %v, want %v", err, tc.is)
			case tc.err != "" && (err == nil || !contains(err.Error(), tc.err)):
				t.Errorf("error %v, want one with %q", err, tc.err)
			case tc.is == nil && tc.err == "" && (err != nil || got != tc.want):
				t.Errorf("Scan: %+v, %v, want %+v", got, err, tc.want)
			}
		})
	}
}

func contains(s, sub string) bool { return bytes.Contains([]byte(s), []byte(sub)) }

func TestReplySplit(t *testing.T) {
	f := newFake(t, func(c *conn) {
		_, _ = io.WriteString(c, "stream: Win.Test.")
		time.Sleep(30 * time.Millisecond)
		_, _ = io.WriteString(c, "EICAR_HDB-1 FO")
		time.Sleep(30 * time.Millisecond)
		_, _ = io.WriteString(c, "UND\x00")
	})
	got, err := New(f.socket, 1).Scan(t.Context(), bytes.NewReader([]byte("x")))
	if err != nil || got.Signature != "Win.Test.EICAR_HDB-1" {
		t.Errorf("Scan: %+v, %v", got, err)
	}
}

func TestNoReply(t *testing.T) {
	f := newFake(t, func(*conn) {})
	_, err := New(f.socket, 1).Scan(t.Context(), bytes.NewReader([]byte("x")))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a closed connection with no reply: %v, want an unexpected EOF", err)
	}
}

// TestRefusedWhileWriting is clamd refusing a stream over its limit: it answers after the first chunk and closes while
// the worker is still writing, so writing fails but the reply is waiting.
func TestRefusedWhileWriting(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "clamd.sock")
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = io.ReadFull(c, make([]byte, len("zINSTREAM\x00")+4+chunkSize)) // the command and one chunk
				_, _ = io.WriteString(c, "INSTREAM size limit exceeded. ERROR\x00")
			}()
		}
	}()
	for i := range 30 {
		_, err := New(socket, 1).Scan(t.Context(), io.LimitReader(zeros{}, 256<<20))
		if !errors.Is(err, ErrSizeLimit) {
			t.Fatalf("run %d: %v, want ErrSizeLimit", i, err)
		}
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestPingReload(t *testing.T) {
	f := newFake(t, func(c *conn) {
		switch c.command {
		case "zPING":
			c.reply("PONG")
		case "zRELOAD":
			c.reply("RELOADING")
		default:
			c.reply("UNKNOWN COMMAND")
		}
	})
	e := New(f.socket, 1)
	if err := e.Ping(t.Context()); err != nil {
		t.Errorf("Ping: %v", err)
	}
	if err := e.Reload(t.Context()); err != nil {
		t.Errorf("Reload: %v", err)
	}
	bad := newFake(t, replying("WAT"))
	if err := New(bad.socket, 1).Ping(t.Context()); err == nil {
		t.Error("Ping accepted a reply that is not PONG")
	}
	if err := New(bad.socket, 1).Reload(t.Context()); err == nil {
		t.Error("Reload accepted a reply that is not RELOADING")
	}
}

func TestVersion(t *testing.T) {
	for _, tc := range []struct {
		reply string
		want  Version
		bad   bool
	}{
		{reply: "ClamAV 1.5.1/27480/Tue Dec  8 09:30:00 2026",
			want: Version{"1.5.1", "daily-27480", time.Date(2026, 12, 8, 9, 30, 0, 0, time.UTC)}},
		{reply: "ClamAV 1.4.3/27456/Fri Mar 21 08:25:22 2025",
			want: Version{"1.4.3", "daily-27456", time.Date(2025, 3, 21, 8, 25, 22, 0, time.UTC)}},
		{reply: "ClamAV 1.5.5", want: Version{Engine: "1.5.5"}},
		{reply: "ClamAV 1.5.1/27480", bad: true},
		{reply: "ClamAV 1.5.1//Tue Dec  8 09:30:00 2026", bad: true},
		{reply: "ClamAV 1.5.1/27480/yesterday", bad: true},
		{reply: "ClamAV /27480/Tue Dec  8 09:30:00 2026", bad: true},
		{reply: "PONG", bad: true},
		{reply: "", bad: true},
	} {
		t.Run(tc.reply, func(t *testing.T) {
			f := newFake(t, replying(tc.reply))
			got, err := New(f.socket, 1).Version(t.Context())
			if tc.bad {
				if err == nil {
					t.Errorf("Version: %+v, want an error", got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("Version: %+v, %v, want %+v", got, err, tc.want)
			}
			if !got.BuiltAt.IsZero() && got.BuiltAt.Location() != time.UTC {
				t.Errorf("BuiltAt is in %v, want UTC", got.BuiltAt.Location())
			}
		})
	}
}

func TestCancel(t *testing.T) {
	released := make(chan error, 1)
	f := newFake(t, func(c *conn) {
		// Never answers; reports when the worker closes the connection.
		_, err := c.Read(make([]byte, 1))
		released <- err
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { _, err := New(f.socket, 1).Scan(ctx, bytes.NewReader([]byte("x"))); done <- err }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Scan: %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Scan did not return after the context was cancelled")
	}
	select {
	case err := <-released:
		if !errors.Is(err, io.EOF) {
			t.Errorf("the fake's read ended with %v, want the connection closed (EOF)", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the connection was not closed")
	}
}

// blocked is a source that gives some bytes, then waits for ctx.
type blocked struct {
	ctx  context.Context
	sent bool
}

func (b *blocked) Read(p []byte) (int, error) {
	if !b.sent {
		b.sent = true
		return copy(p, "some bytes"), nil
	}
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func TestCancelMidStream(t *testing.T) {
	f := newFake(t, func(*conn) {})
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	_, err := New(f.socket, 1).Scan(ctx, &blocked{ctx: ctx})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Scan: %v, want context.Canceled", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Scan took %v to return", d)
	}
	if got := <-f.seen; got.ended {
		t.Error("the stream was ended, so clamd would scan what it has")
	}
}

func TestSourceFails(t *testing.T) {
	boom := errors.New("the source failed")
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"an error", boom},
		{"a truncated source", io.ErrUnexpectedEOF},
		{"a network error", &net.OpError{Op: "read", Err: errors.New("connection reset")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, replying("stream: OK"))
			up := obs.DependencyUp.WithLabelValues("clamd")
			up.Set(1)
			src := io.MultiReader(bytes.NewReader([]byte("some bytes")), errReader{tc.err})
			reply, err := New(f.socket, 1).Scan(t.Context(), src)
			if !errors.Is(err, tc.err) || reply.Clean {
				t.Errorf("Scan: %+v, %v, want the source's error and no verdict", reply, err)
			}
			if got := <-f.seen; got.ended {
				t.Error("the stream was ended, so a truncated file would be scanned as whole")
			}
			if v := testutil.ToFloat64(up); v != 1 {
				t.Errorf("dependency_up = %v after the source failed, want it unchanged", v)
			}
		})
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestPoolSize(t *testing.T) {
	hold := make(chan struct{})
	f := newFake(t, func(c *conn) { <-hold; c.reply("stream: OK") })
	// Released on a failure too: the fake's cleanup, which runs after this one, waits for its connections.
	release := sync.OnceFunc(func() { close(hold) })
	t.Cleanup(release)
	e := New(f.socket, 3)
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if _, err := e.Scan(t.Context(), bytes.NewReader([]byte("x"))); err != nil {
				t.Error(err)
			}
		})
	}
	waitFor(t, func() bool { return f.open.Load() == 3 })
	time.Sleep(100 * time.Millisecond) // the other seven must not connect
	if n := f.open.Load(); n != 3 {
		t.Errorf("%d connections open with a poolSize of 3", n)
	}

	// With every slot taken, a Ping waits, and gives up with its own error when its deadline passes: it does not
	// connect, and it is no sign that clamd is down.
	up := obs.DependencyUp.WithLabelValues("clamd")
	up.Set(1)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := e.Ping(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Ping with every slot busy: %v, want a deadline error", err)
	}
	if v := testutil.ToFloat64(up); v != 1 {
		t.Errorf("dependency_up = %v after a deadline while waiting for a slot, want it unchanged", v)
	}
	release()
	wg.Wait()
	if p := f.peak.Load(); p != 3 {
		t.Errorf("peak %d connections, want 3", p)
	}
}

func TestPoolSizeBelowOne(t *testing.T) {
	f := newFake(t, replying("PONG"))
	for _, n := range []int{0, -4} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		if err := New(f.socket, n).Ping(ctx); err != nil {
			t.Errorf("poolSize %d: %v", n, err)
		}
		cancel()
	}
}

func TestReporting(t *testing.T) {
	up := obs.DependencyUp.WithLabelValues("clamd")
	dir := t.TempDir()

	up.Set(1)
	if err := New(filepath.Join(dir, "none.sock"), 1).Ping(t.Context()); err == nil {
		t.Fatal("Ping to no socket succeeded")
	}
	if v := testutil.ToFloat64(up); v != 0 {
		t.Errorf("dependency_up after a refused connection = %v, want 0", v)
	}

	// clamd answered, whatever the answer.
	for _, reply := range []string{"PONG", "UNKNOWN COMMAND"} {
		up.Set(0)
		f := newFake(t, replying(reply))
		_ = New(f.socket, 1).Ping(t.Context())
		if v := testutil.ToFloat64(up); v != 1 {
			t.Errorf("dependency_up after %q = %v, want 1", reply, v)
		}
	}
	up.Set(0)
	f := newFake(t, replying("INSTREAM size limit exceeded. ERROR"))
	_, _ = New(f.socket, 1).Scan(t.Context(), bytes.NewReader([]byte("x")))
	if v := testutil.ToFloat64(up); v != 1 {
		t.Errorf("dependency_up after ErrSizeLimit = %v, want 1", v)
	}

	// A cancelled context is the caller's own.
	up.Set(1)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_ = New(filepath.Join(dir, "none.sock"), 1).Ping(ctx)
	if v := testutil.ToFloat64(up); v != 1 {
		t.Errorf("dependency_up after a cancelled call = %v, want unchanged 1", v)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatal("timed out waiting")
}
