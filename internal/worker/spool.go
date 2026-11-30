package worker

import (
	"context"
	"log/slog"
	"time"
)

// The spool's health. A worker fans an archive out only while its last call to the spool succeeded; otherwise it scans the
// archive's entries itself, inline. It looks at the spool every 10 seconds with a cheap call, and says what it finds in its status.

func (w *Worker) storeName() string {
	if w.Spool == nil {
		return ""
	}
	if !w.spoolOK.Load() {
		return "down"
	}
	return w.Spool.Describe()
}

// checkSpool makes a cheap call to the spool and records whether it answered.
func (w *Worker) checkSpool(ctx context.Context) {
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := w.Spool.List(pctx, "check/"); err != nil {
		w.spoolDown(err)
		return
	}
	if !w.spoolOK.Swap(true) {
		w.log(slog.LevelInfo, "spool.up")
	}
}

// spoolDown records that the spool failed: new archives are scanned inline until it answers again.
func (w *Worker) spoolDown(err error) {
	if w.spoolOK.Swap(false) {
		w.log(slog.LevelError, "spool.down", "err", errText(err))
	}
}
