package worker

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/spool"
)

// The unpacker's own tasks. An unpacker is a worker with no engine: it takes archives from the unpack streams, runs as many walks as
// it has processors, and keeps three things true about itself. It is in the set of unpackers that can do work only while its last call
// to the spool succeeded and it is not stopping, which is what lets a worker decide whether to hand an archive over. It renews each
// lease at least every 10 seconds, so a stale unpacker finds out at its next ledger call. And, once a minute, it removes what no
// archive owns any more from the spool and from the ledger.

func (w *Worker) roleName() string {
	if w.Unpacker {
		return "unpacker"
	}
	return "worker"
}

func (w *Worker) storeName() string {
	if w.Spool == nil {
		return ""
	}
	return w.Spool.Describe()
}

// beat says that this unpacker can do work, if it can: a cheap call to the spool shows whether it is out of reach, and when it is
// the unpacker leaves the set until it answers again.
func (w *Worker) beat(ctx context.Context) {
	if w.stopping.Load() {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := w.Spool.List(pctx, "check/"); err != nil {
		if w.spoolOK.Swap(false) {
			w.log(slog.LevelError, "spool.down", "err", errText(err))
		}
		w.leave()
		return
	}
	if !w.spoolOK.Swap(true) {
		w.log(slog.LevelInfo, "spool.up")
	}
	w.noteValkey(w.UnpackQueue.UnpackBeat(ctx, w.ID))
	if limit, reserved, err := w.UnpackQueue.SpoolState(ctx); err == nil {
		var use int64
		for _, v := range reserved {
			use += v
		}
		w.Metrics.SpoolLimit.Set(float64(limit))
		w.Metrics.SpoolReserved.Set(float64(use))
	}
}

// leave removes the unpacker from the set of those that can do work: it is stopping, or its spool is out of reach.
func (w *Worker) leave() {
	w.noteValkey(w.UnpackQueue.UnpackLeave(w.bg, w.ID))
}

// janitor removes what an unpacker that was lost left behind. It lists the job prefixes in the service's area of the spool, and the
// writes in progress under them, which a listing of items does not show but which hold space; it removes a prefix, and aborts a write,
// when the job's record no longer exists, when its epoch is not the record's current one, or when it is older than the job deadline.
// It also removes the reservation of a job whose record is gone.
func (w *Worker) janitor(ctx context.Context) {
	if w.stopping.Load() || !w.spoolOK.Load() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	items, err := w.Spool.List(ctx, "")
	if err != nil {
		w.log(slog.LevelWarn, "janitor.failed", "err", errText(err))
		return
	}
	incs, err := w.Spool.ListIncomplete(ctx, "")
	if err != nil {
		w.log(slog.LevelWarn, "janitor.failed", "err", errText(err))
		return
	}
	now := time.Now()
	stale := func(name string, at time.Time, memo map[string]bool) bool {
		jk, rest, ok := strings.Cut(name, "/")
		epoch, _, _ := strings.Cut(rest, "/")
		if !ok {
			return false // not an archive's: left alone
		}
		if v, done := memo[jk+"/"+epoch]; done {
			return v
		}
		rec, found, gerr := w.UnpackQueue.Get(ctx, queue.JobKey(jk))
		w.noteValkey(gerr)
		var gone bool
		switch {
		case gerr != nil:
			return false
		case !found:
			gone = true
		case itoa(rec.Epoch) != epoch:
			gone = true // an earlier epoch's: the archive was taken again, and its items are of no use
		case now.Sub(at) > w.Cfg.JobTimeout:
			gone = true
		}
		memo[jk+"/"+epoch] = gone
		return gone
	}
	memo := map[string]bool{}
	var names []string
	for _, it := range items {
		if stale(it.Name, it.Modified, memo) {
			names = append(names, it.Name)
		}
	}
	if len(names) > 0 {
		if err := w.Spool.Delete(ctx, names...); err != nil {
			w.log(slog.LevelWarn, "janitor.failed", "err", errText(err))
		} else {
			w.log(slog.LevelInfo, "janitor.removed", "items", len(names))
		}
	}
	memo = map[string]bool{}
	aborted := 0
	for _, in := range incs {
		if stale(in.Name, in.Initiated, memo) {
			if w.Spool.Abort(ctx, spool.Incomplete{Name: in.Name, Initiated: in.Initiated}) == nil {
				aborted++
			}
		}
	}
	if aborted > 0 {
		w.log(slog.LevelInfo, "janitor.aborted", "writes", aborted)
	}
	_, reserved, err := w.UnpackQueue.SpoolState(ctx)
	if err != nil {
		return
	}
	for key := range reserved {
		// Allowed only for a job whose record is gone: the script refuses otherwise.
		_, _ = w.UnpackQueue.SpoolFree(ctx, nil, key)
	}
}

func itoa(n int64) string {
	var b [20]byte
	i := len(b)
	if n == 0 {
		return "0"
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
