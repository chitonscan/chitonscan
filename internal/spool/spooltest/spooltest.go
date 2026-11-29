// Package spooltest is the contract of a spool as tests: every implementation of spool.Store must pass it.
package spooltest

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/spool"
)

// Factory makes a store with nothing in it, under a prefix of its own, with credentials that may write.
type Factory func(t *testing.T) spool.Store

func write(t *testing.T, s spool.Store, name string, data []byte) {
	t.Helper()
	ctx := context.Background()
	w, err := s.Put(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if n, err := w.Commit(ctx); err != nil || n != int64(len(data)) {
		t.Fatalf("commit: %d %v, want %d", n, err, len(data))
	}
}

func read(t *testing.T, s spool.Store, name string) []byte {
	t.Helper()
	r, err := s.Get(context.Background(), name)
	if err != nil {
		t.Fatalf("get %s: %v", name, err)
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Run runs the contract.
func Run(t *testing.T, newStore Factory) {
	ctx := context.Background()
	data := bytes.Repeat([]byte("0123456789abcdef"), 1<<14) // 256 KiB

	t.Run("an item is invisible until it is complete", func(t *testing.T) {
		s := newStore(t)
		w, err := s.Put(ctx, "j/1/0")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Get(ctx, "j/1/0"); !errors.Is(err, spool.ErrNotFound) {
			t.Fatalf("a half-written item was read: %v", err)
		}
		if items, _ := s.List(ctx, "j/1/"); len(items) != 0 {
			t.Fatalf("a half-written item was listed: %v", items)
		}
		if _, err := w.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if got := read(t, s, "j/1/0"); !bytes.Equal(got, data) {
			t.Fatal("the item is not what was written")
		}
	})

	t.Run("an item of no bytes and one of unknown size are items", func(t *testing.T) {
		s := newStore(t)
		write(t, s, "j/1/empty", nil)
		if got := read(t, s, "j/1/empty"); len(got) != 0 {
			t.Fatalf("%d bytes", len(got))
		}
		big := bytes.Repeat(data, 24) // a few MiB, in several writes
		w, _ := s.Put(ctx, "j/1/big")
		for off := 0; off < len(big); off += 100_000 {
			if _, err := w.Write(big[off:min(off+100_000, len(big))]); err != nil {
				t.Fatal(err)
			}
		}
		if n, err := w.Commit(ctx); err != nil || n != int64(len(big)) {
			t.Fatalf("%d %v", n, err)
		}
		if !bytes.Equal(read(t, s, "j/1/big"), big) {
			t.Fatal("a streamed item is not what was written")
		}
	})

	t.Run("a range", func(t *testing.T) {
		s := newStore(t)
		write(t, s, "j/1/a", data)
		for _, c := range [][2]int64{{0, 10}, {1000, 5000}, {int64(len(data)) - 7, 7}, {int64(len(data)) - 7, 100}} {
			r, err := s.GetRange(ctx, "j/1/a", c[0], c[1])
			if err != nil {
				t.Fatal(err)
			}
			got, _ := io.ReadAll(r)
			_ = r.Close()
			want := data[c[0]:min(c[0]+c[1], int64(len(data)))]
			if !bytes.Equal(got, want) {
				t.Fatalf("range %v: %d bytes, want %d", c, len(got), len(want))
			}
		}
		if _, err := s.GetRange(ctx, "j/1/none", 0, 1); !errors.Is(err, spool.ErrNotFound) {
			t.Fatalf("a range of a missing item: %v", err)
		}
	})

	t.Run("list by prefix and delete", func(t *testing.T) {
		s := newStore(t)
		for _, n := range []string{"j/1/0", "j/1/1", "j/2/0", "k/1/0"} {
			write(t, s, n, []byte(n))
		}
		items, err := s.List(ctx, "j/")
		if err != nil || len(items) != 3 || items[0].Name != "j/1/0" || items[2].Name != "j/2/0" || items[0].Size != 5 {
			t.Fatalf("%+v %v", items, err)
		}
		if err := s.Delete(ctx, "j/1/0", "j/1/1", "no/such"); err != nil {
			t.Fatal(err)
		}
		if items, _ := s.List(ctx, "j/"); len(items) != 1 || items[0].Name != "j/2/0" {
			t.Fatalf("%+v", items)
		}
		if _, err := s.Get(ctx, "j/1/0"); !errors.Is(err, spool.ErrNotFound) {
			t.Fatalf("a deleted item: %v", err)
		}
	})

	t.Run("a write begun and never completed can be found and discarded", func(t *testing.T) {
		s := newStore(t)
		w, _ := s.Put(ctx, "j/1/half")
		_, _ = w.Write(bytes.Repeat([]byte("x"), 12<<20)) // past two parts, so that the store holds something
		var inc []spool.Incomplete
		deadline := time.Now().Add(10 * time.Second)
		for len(inc) == 0 && time.Now().Before(deadline) {
			inc, _ = s.ListIncomplete(ctx, "j/")
			time.Sleep(50 * time.Millisecond)
		}
		if len(inc) != 1 || inc[0].Name != "j/1/half" {
			t.Fatalf("incomplete writes: %+v", inc)
		}
		if err := s.Abort(ctx, inc[0]); err != nil {
			t.Fatal(err)
		}
		if inc, _ := s.ListIncomplete(ctx, "j/"); len(inc) != 0 {
			t.Fatalf("after the abort: %+v", inc)
		}
		w.Abort() // safe afterwards
	})

	t.Run("an aborted writer leaves nothing", func(t *testing.T) {
		s := newStore(t)
		w, _ := s.Put(ctx, "j/1/x")
		_, _ = w.Write(bytes.Repeat([]byte("x"), 12<<20))
		w.Abort()
		w.Abort()
		if _, err := s.Get(ctx, "j/1/x"); !errors.Is(err, spool.ErrNotFound) {
			t.Fatalf("an aborted item was read: %v", err)
		}
		if inc, _ := s.ListIncomplete(ctx, "j/"); len(inc) != 0 {
			t.Fatalf("incomplete writes after an abort: %+v", inc)
		}
	})

	t.Run("the start-up check of an unpacker", func(t *testing.T) {
		s := newStore(t)
		if err := s.Check(ctx, true); err != nil {
			t.Fatalf("an unpacker's check: %v", err)
		}
		if items, _ := s.List(ctx, ""); len(items) != 0 {
			t.Fatalf("the check left %+v", items)
		}
	})
}
