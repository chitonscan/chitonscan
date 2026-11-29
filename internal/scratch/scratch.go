// Package scratch is a worker's ledger of its scratch volume: what is reserved of it, by the byte, by the
// jobs that will use it. Nothing writes to the volume without a reservation, so a job that is admitted can
// always finish, and a job the volume cannot hold yet waits instead of failing.
package scratch

import (
	"errors"
	"sync"
)

// Errors of a reservation.
var (
	// ErrBusy is a reservation the ledger cannot cover now, and could once other jobs end.
	ErrBusy = errors.New("scratch: no room yet")
	// ErrNever is a reservation larger than the ledger's total: it could never fit, even alone.
	ErrNever = errors.New("scratch: no scratch space")
)

// Ledger counts reservations against a total. It is safe for concurrent use.
type Ledger struct {
	mu       sync.Mutex
	total    int64
	reserved int64
}

// New returns a ledger of total bytes; a total below zero is zero.
func New(total int64) *Ledger {
	return &Ledger{total: max(total, 0)}
}

// Total is the most the ledger can reserve.
func (l *Ledger) Total() int64 { return l.total }

// Reserved is what is reserved now.
func (l *Ledger) Reserved() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.reserved
}

// Free is what is not reserved.
func (l *Ledger) Free() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.total - l.reserved
}

// Reservation is one job's share of the ledger. It is safe for concurrent use. The zero value holds nothing and
// belongs to no ledger.
type Reservation struct {
	l    *Ledger
	mu   sync.Mutex
	held int64
}

// NewReservation returns an empty reservation.
func (l *Ledger) NewReservation() *Reservation { return &Reservation{l: l} }

// Free is what the ledger has unreserved: what a reservation could still grow by.
func (r *Reservation) Free() int64 { return r.l.Free() }

// Held is what the reservation holds.
func (r *Reservation) Held() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.held
}

// Set makes the reservation hold exactly n bytes. Raising it needs the difference to be free: when it is not,
// the answer is ErrBusy, or ErrNever when n exceeds the ledger's total, which no other job's ending could cure.
// Lowering it cannot fail. A failed Set changes nothing.
func (r *Reservation) Set(n int64) error {
	if n < 0 {
		n = 0
	}
	l := r.l
	r.mu.Lock()
	defer r.mu.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	switch d := n - r.held; {
	case d <= 0:
	case n > l.total:
		return ErrNever
	case l.reserved+d > l.total:
		return ErrBusy
	}
	l.reserved += n - r.held
	r.held = n
	return nil
}

// Grow adds n bytes if the ledger has them free, and reports whether it did.
func (r *Reservation) Grow(n int64) bool {
	if n <= 0 {
		return true
	}
	l := r.l
	r.mu.Lock()
	defer r.mu.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.reserved+n > l.total {
		return false
	}
	l.reserved += n
	r.held += n
	return true
}

// Shrink gives up to n bytes back, never below zero.
func (r *Reservation) Shrink(n int64) {
	if n <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n = min(n, r.held)
	r.l.mu.Lock()
	r.l.reserved -= n
	r.l.mu.Unlock()
	r.held -= n
}

// Close gives everything back. It is safe to call more than once.
func (r *Reservation) Close() { r.Shrink(r.Held()) }
