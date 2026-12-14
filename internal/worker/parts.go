package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"

	"github.com/chitonscan/chitonscan/internal/store"
)

// maxPart is more than a walk writes to one part, which archive.size bounds; store.Put sizes its upload by it, and up
// to this its pieces stay at their least.
const maxPart = 128 << 30

// PartStore is the working bucket as a walk writes and reads its parts.
type PartStore interface {
	Put(ctx context.Context, key string, r io.Reader, max int64) (store.Hashes, error)
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	GetRange(ctx context.Context, key string, off, n int64) (io.ReadCloser, error)
}

// Parts is pipeline.Parts over the working bucket.
type Parts struct{ Store PartStore }

func objectKey(scanID string, n int) string { return fmt.Sprintf("artefacts/%s/parts/%d", scanID, n) }

// PutPart writes part n and returns its SHA-256.
func (p Parts) PutPart(ctx context.Context, scanID string, n int, r io.Reader) (string, error) {
	h, err := p.Store.Put(ctx, objectKey(scanID, n), r, maxPart)
	if err != nil {
		return "", fromStore(err)
	}
	return hex.EncodeToString(h.SHA256), nil
}

// OpenPart reads part n, failing at its end if it is not what sum says it is.
func (p Parts) OpenPart(ctx context.Context, scanID string, n int, sum string) (io.ReadCloser, error) {
	body, err := p.Store.Get(ctx, objectKey(scanID, n))
	if err != nil {
		return nil, fromStore(err)
	}
	return &hashed{ReadCloser: storeBody{body}, h: sha256.New(), want: sum}, nil
}

// OpenPartRange reads a range of part n.
func (p Parts) OpenPartRange(ctx context.Context, scanID string, n int, off, length int64) (io.ReadCloser, error) {
	body, err := p.Store.GetRange(ctx, objectKey(scanID, n), off, length)
	if err != nil {
		return nil, fromStore(err)
	}
	return storeBody{body}, nil
}

var errPartChanged = errors.New("worker: a part does not match its SHA-256")

// hashed is a part being read, checked against its hash at its end.
type hashed struct {
	io.ReadCloser
	h    hash.Hash
	want string
}

func (r *hashed) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.h.Write(p[:n])
	if errors.Is(err, io.EOF) && hex.EncodeToString(r.h.Sum(nil)) != r.want {
		err = errPartChanged
	}
	return n, err
}
