package spool

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
)

// Memory is a Store in memory, for tests. It keeps what a real store would: complete items, and writes in progress that
// hold space and can be listed and aborted. Reads can be refused or made to fail, to test the code around them.
type Memory struct {
	mu    sync.Mutex
	items map[string]memItem
	open  map[*memWriter]struct{}
	now   func() time.Time

	// ReadOnly makes every write fail with ErrDenied, as a worker's credentials do.
	ReadOnly bool
	// Down makes every call fail, as an unreachable store does.
	Down bool
	// Tamper, when set, is given the bytes of every item that is read whole, and returns the bytes that the reader gets.
	Tamper func(name string, data []byte) []byte
	// Fail, when set, is asked before every call with its name and the item's name; a non-nil answer is the call's error.
	Fail func(op, name string) error
}

type memItem struct {
	data     []byte
	modified time.Time
}

// NewMemory returns an empty store.
func NewMemory() *Memory {
	return &Memory{items: map[string]memItem{}, open: map[*memWriter]struct{}{}, now: time.Now}
}

// SetClock sets the clock the store dates its items with.
func (m *Memory) SetClock(now func() time.Time) { m.now = now }

func (m *Memory) gate(op, name string) error {
	if m.Down {
		return errors.New("spool: unreachable")
	}
	if m.Fail != nil {
		return m.Fail(op, name)
	}
	return nil
}

// Put implements Store.
func (m *Memory) Put(_ context.Context, name string) (Writer, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.gate("put", name); err != nil {
		return nil, err
	}
	if m.ReadOnly {
		return nil, ErrDenied
	}
	w := &memWriter{m: m, name: name, started: m.now()}
	m.open[w] = struct{}{}
	return w, nil
}

type memWriter struct {
	m       *Memory
	name    string
	started time.Time
	buf     bytes.Buffer
	done    bool
}

func (w *memWriter) Write(p []byte) (int, error) {
	w.m.mu.Lock()
	defer w.m.mu.Unlock()
	if w.done {
		return 0, errors.New("spool: write after the end")
	}
	if err := w.m.gate("write", w.name); err != nil {
		return 0, err
	}
	return w.buf.Write(p)
}

func (w *memWriter) Commit(context.Context) (int64, error) {
	w.m.mu.Lock()
	defer w.m.mu.Unlock()
	if w.done {
		return 0, errors.New("spool: committed or aborted")
	}
	if err := w.m.gate("commit", w.name); err != nil {
		return 0, err
	}
	w.done = true
	delete(w.m.open, w)
	w.m.items[w.name] = memItem{data: bytes.Clone(w.buf.Bytes()), modified: w.m.now()}
	return int64(w.buf.Len()), nil
}

func (w *memWriter) Abort() {
	w.m.mu.Lock()
	defer w.m.mu.Unlock()
	if !w.done {
		w.done = true
		delete(w.m.open, w)
	}
}

// Get implements Store.
func (m *Memory) Get(_ context.Context, name string) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.gate("get", name); err != nil {
		return nil, err
	}
	it, ok := m.items[name]
	if !ok {
		return nil, ErrNotFound
	}
	if m.Tamper != nil {
		return io.NopCloser(bytes.NewReader(m.Tamper(name, it.data))), nil
	}
	return io.NopCloser(bytes.NewReader(it.data)), nil
}

// GetRange implements Store.
func (m *Memory) GetRange(_ context.Context, name string, offset, length int64) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.gate("getrange", name); err != nil {
		return nil, err
	}
	it, ok := m.items[name]
	if !ok {
		return nil, ErrNotFound
	}
	if offset < 0 || offset > int64(len(it.data)) {
		return nil, errors.New("spool: range out of the item")
	}
	end := min(offset+length, int64(len(it.data)))
	return io.NopCloser(bytes.NewReader(it.data[offset:end])), nil
}

// Delete implements Store.
func (m *Memory) Delete(_ context.Context, names ...string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.gate("delete", strings.Join(names, ",")); err != nil {
		return err
	}
	if m.ReadOnly {
		return ErrDenied
	}
	for _, n := range names {
		delete(m.items, n)
	}
	return nil
}

// List implements Store.
func (m *Memory) List(_ context.Context, prefix string) ([]Item, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.gate("list", prefix); err != nil {
		return nil, err
	}
	var out []Item
	for n, it := range m.items {
		if strings.HasPrefix(n, prefix) {
			out = append(out, Item{Name: n, Size: int64(len(it.data)), Modified: it.modified})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ListIncomplete implements Store.
func (m *Memory) ListIncomplete(_ context.Context, prefix string) ([]Incomplete, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.gate("listincomplete", prefix); err != nil {
		return nil, err
	}
	var out []Incomplete
	for w := range m.open {
		if strings.HasPrefix(w.name, prefix) {
			out = append(out, Incomplete{Name: w.name, Initiated: w.started})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Abort implements Store.
func (m *Memory) Abort(_ context.Context, inc Incomplete) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.gate("abort", inc.Name); err != nil {
		return err
	}
	if m.ReadOnly {
		return ErrDenied
	}
	for w := range m.open {
		if w.name == inc.Name {
			w.done = true
			delete(m.open, w)
		}
	}
	return nil
}

// Check implements Store.
func (m *Memory) Check(ctx context.Context, write bool) error {
	if err := m.gate("check", ""); err != nil {
		return err
	}
	if write == m.ReadOnly {
		return errors.New("spool: the credentials' access is not what the role needs")
	}
	return nil
}

// Describe implements Store.
func (m *Memory) Describe() string { return "memory" }

// Bytes is the content of an item, for a test.
func (m *Memory) Bytes(name string) ([]byte, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	it, ok := m.items[name]
	return bytes.Clone(it.data), ok
}

// Put is a helper for tests: a complete item in one call.
func (m *Memory) PutBytes(name string, data []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items[name] = memItem{data: bytes.Clone(data), modified: m.now()}
}

// Names are the names of the complete items, sorted.
func (m *Memory) Names() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.items))
	for n := range m.items {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Writes is how many writes are in progress.
func (m *Memory) Writes() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.open)
}

// ReadOnlyView is the store as a worker's credentials see it: everything reads, and a write, a delete or an abort is refused.
func (m *Memory) ReadOnlyView() Store { return readOnlyView{m} }

type readOnlyView struct{ m *Memory }

func (v readOnlyView) Put(context.Context, string) (Writer, error) { return nil, ErrDenied }
func (v readOnlyView) Get(ctx context.Context, name string) (io.ReadCloser, error) {
	return v.m.Get(ctx, name)
}
func (v readOnlyView) GetRange(ctx context.Context, name string, off, n int64) (io.ReadCloser, error) {
	return v.m.GetRange(ctx, name, off, n)
}
func (v readOnlyView) Delete(context.Context, ...string) error { return ErrDenied }
func (v readOnlyView) List(ctx context.Context, prefix string) ([]Item, error) {
	return v.m.List(ctx, prefix)
}
func (v readOnlyView) ListIncomplete(ctx context.Context, prefix string) ([]Incomplete, error) {
	return v.m.ListIncomplete(ctx, prefix)
}
func (v readOnlyView) Abort(context.Context, Incomplete) error { return ErrDenied }
func (v readOnlyView) Check(ctx context.Context, write bool) error {
	if write {
		return errors.New("spool: these credentials cannot write")
	}
	return v.m.gate("check", "")
}
func (v readOnlyView) Describe() string { return "memory (read only)" }
