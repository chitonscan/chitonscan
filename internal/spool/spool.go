// Package spool is where an archive's bundles are kept while it is scanned. The design states a contract and names no
// product: write an item of unknown size that no reader sees until it is complete, read an item whole or by range, delete,
// list by prefix, find and discard writes begun and never completed, and expire by age. This package is that contract as
// an interface; a store that is S3-compatible is the first implementation (s3.go), and an in-memory one serves the tests
// (memory.go). Any worker may walk an archive, so every worker's credentials read, write and delete in the service's area.
package spool

import (
	"context"
	"errors"
	"io"
	"time"
)

// ErrNotFound is an item that does not exist, or is not complete.
var ErrNotFound = errors.New("spool: no such item")

// ErrDenied is an operation the credentials do not allow.
var ErrDenied = errors.New("spool: not allowed")

// Item is a complete item.
type Item struct {
	Name     string
	Size     int64
	Modified time.Time
}

// Incomplete is a write that was begun and never completed. It holds space in the store that a listing of items does not
// show.
type Incomplete struct {
	Name      string
	Initiated time.Time
}

// Writer is an item being written. It is invisible to readers until Commit returns. Write streams bytes in; on any error,
// and when the writer is abandoned, Abort discards what was sent.
type Writer interface {
	io.Writer
	// Commit completes the item, and returns its size. After it the item can be read.
	Commit(ctx context.Context) (size int64, err error)
	// Abort discards the write. It is safe after Commit and more than once.
	Abort()
}

// Store is the spool. Names are paths of the form `<job key>/<generation>/<name>`, under the service's own prefix, which a Store
// adds itself; no name comes from an archive. A Store is safe for concurrent use.
type Store interface {
	// Put starts writing an item whose size is not known. partSize is how much the store buffers before it sends a part, and
	// bounds the memory of a write; a store that does not work in parts ignores it.
	Put(ctx context.Context, name string) (Writer, error)
	// Get reads an item whole, as a stream. ErrNotFound if it does not exist.
	Get(ctx context.Context, name string) (io.ReadCloser, error)
	// GetRange reads length bytes from offset.
	GetRange(ctx context.Context, name string, offset, length int64) (io.ReadCloser, error)
	// Delete removes items. Names that do not exist are not an error.
	Delete(ctx context.Context, names ...string) error
	// List lists the complete items under a prefix, paged internally, in name order.
	List(ctx context.Context, prefix string) ([]Item, error)
	// ListIncomplete lists the writes begun and not completed under a prefix.
	ListIncomplete(ctx context.Context, prefix string) ([]Incomplete, error)
	// Abort discards an incomplete write.
	Abort(ctx context.Context, w Incomplete) error
	// Check is the start-up check. With write true, as every worker calls it, it checks that it can write, read back, list and
	// delete a small item under its prefix, and that the store expires what nothing removed. With write false it checks that it
	// can read and that it cannot write. A failure names the call.
	Check(ctx context.Context, write bool) error
	// Describe is what is safe to log of where the spool is, and never holds a credential.
	Describe() string
}

// Prefix of the items of one walk of an archive: `<job key>/<generation>/`.
func Prefix(jobKey string, gen int64) string { return jobKey + "/" + itoa(gen) + "/" }

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
