package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"strconv"
	"time"

	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/seal"
	"github.com/chitonscan/chitonscan/internal/spool"
)

// A bundle job is the scanning of one item of the spool. The worker streams the item into its engine, in one request, with nothing
// written to its disk, and reports the result to the archive's aggregate. The unpacker, which wrote the item, deletes it when it sees
// the result.

// BundleScanner scans a bundle as it streams in. The pipeline is one.
type BundleScanner interface {
	ScanBundle(ctx context.Context, r io.Reader, form string, seq int, excepted bool) (queue.BundleResult, error)
}

// errBundleChecksum is a bundle that is not the bytes the unpacker said it wrote.
var errBundleChecksum = errors.New("bundle checksum mismatch")

// handoverHook is the pipeline's call, once it has found an archive above the largest file: it hands the job to the unpackers if
// one is alive, and so the worker lets go of it at once.
func (w *Worker) handoverHook(rec queue.Job, hold queue.Hold) func(ctx context.Context) (bool, error) {
	if w.Spool == nil || w.Unpacker {
		return nil // no spool: the worker scans an archive itself
	}
	return func(ctx context.Context) (bool, error) {
		handed, held, err := w.Queue.Handover(ctx, hold, rec.Key)
		w.noteValkey(err)
		if err != nil {
			return false, err
		}
		if !held {
			return false, errLeaseLost
		}
		return handed, nil
	}
}

// bundleStream is a bundle's item as the scanner reads it: it takes the SHA-256 and the byte count as the bytes go by, and remembers a
// read that failed, which is not the end of the item.
type bundleStream struct {
	r   io.Reader
	h   hash.Hash
	n   int64
	err error
}

func (b *bundleStream) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.h.Write(p[:n])
	b.n += int64(n)
	if err != nil && err != io.EOF {
		b.err = err
	}
	return n, err
}

// itemName is the item of a bundle job: <archive's job key>/<its epoch>/<number>, with .c for a chunk.
func itemName(rec queue.Job) string {
	name := string(rec.Parent) + "/" + strconv.FormatInt(rec.PEpoch, 10) + "/" + strconv.FormatInt(rec.Seq, 10)
	if rec.Form == pipeline.FormChunk {
		name += ".c"
	}
	return name
}

// runBundle runs a bundle job, in place of steps 5 to 9 of runJob: stream the item, scan it, and end the job with the result, which goes
// into its archive's aggregate. There is no callback.
func (w *Worker) runBundle(js *jobState, sctx context.Context, rec queue.Job, hold queue.Hold, s *summary) {
	s.outcome = "cancelled" // not a finished job: the generic log line and metrics do not apply
	bs, ok := w.Runner.(BundleScanner)
	if !ok || w.Spool == nil {
		w.log(slog.LevelError, "bundle.unsupported", "job_key", string(rec.Key))
		return
	}
	var res queue.BundleResult
	t0 := time.Now()
	body, err := w.Spool.Get(sctx, itemName(rec))
	js.scanning.Store(true) // opened, or not: from here a stopping worker lets it carry on or hands it back at its grace
	if err == nil {
		// The item is scanned as it streams in, with no file between. Its SHA-256 is taken on the stream and what the scan found is held
		// until the item has ended, so that bytes that do not match what the unpacker wrote are never reported: the bundle fails,
		// with nothing from them. A mismatch discards everything found in those bytes.
		bstream := &bundleStream{r: io.LimitReader(body, w.Cfg.MaxTotalBytes+1), h: sha256.New()}
		var serr error
		res, serr = bs.ScanBundle(sctx, bstream, rec.Form, int(rec.Seq), rec.Excepted)
		if serr == nil && bstream.err == nil {
			_, _ = io.Copy(io.Discard, bstream) // what the scan left unread: the tar's end, or what follows a detection
		}
		_ = body.Close()
		switch {
		case sctx.Err() != nil:
			// the deadline, a lost lease or a shutdown: decided below
		case bstream.err != nil:
			err = fmt.Errorf("bundle fetch: %w", bstream.err) // the stream broke: not a result, another worker's take
		case serr != nil:
			// The engine could not be reached for a minute: hand the bundle back, and stop taking work.
			w.engineDown()
			w.handBack(rec, hold, seal.Credentials{})
			return
		case bstream.n > w.Cfg.MaxTotalBytes || hex.EncodeToString(bstream.h.Sum(nil)) != rec.SHA:
			err = errBundleChecksum
			res = queue.BundleResult{Outcome: queue.OutcomeFailed, Name: err.Error()}
		}
	}
	switch {
	case err == nil:
	case errors.Is(err, errBundleChecksum):
	case sctx.Err() == nil:
		// The item is gone or the spool is out of reach. Nothing is reported: the lease lapses, the reaper requeues the bundle, and
		// when its attempts are used up it ends `failed`; if the archive has ended, the bundle is dropped at its next take.
		reason := "gone"
		if !errors.Is(err, spool.ErrNotFound) {
			reason = "spool"
		}
		w.Metrics.BundlesTotal.WithLabelValues(reason).Inc()
		w.log(slog.LevelWarn, "bundle.fetch_failed", "job_key", string(rec.Key), "seq", rec.Seq, "err", errText(err))
		return
	}
	if sctx.Err() != nil {
		switch cause := context.Cause(sctx); {
		case errors.Is(cause, context.DeadlineExceeded):
			res = queue.BundleResult{Outcome: queue.OutcomeFailed, Name: pipeline.ErrTimedOut}
		case errors.Is(cause, errShutdown):
			w.handBack(rec, hold, seal.Credentials{})
			return
		default:
			return // the lease was lost
		}
	}
	res.SigVersion = w.signatureVersion()
	var agg queue.Aggregate
	held, herr := w.holdCall(w.bg, func(ctx context.Context) (bool, error) {
		a, ok, err := w.Queue.BundleDone(ctx, hold, rec.Key, res)
		agg = a
		return ok, err
	})
	if herr != nil || !held {
		if herr == nil {
			w.Metrics.LeaseLost.Inc()
		}
		return
	}
	w.Metrics.BundlesTotal.WithLabelValues(string(res.Outcome)).Inc()
	level := slog.LevelInfo
	if res.Outcome == queue.OutcomeInfected || res.Outcome == queue.OutcomeRejected || res.Outcome == queue.OutcomeLimit {
		level = slog.LevelWarn
	} else if res.Outcome == queue.OutcomeFailed {
		level = slog.LevelError
	}
	w.log(level, "bundle.finished", "job", string(rec.Parent), "seq", rec.Seq, "lane", rec.Lane, "outcome", string(res.Outcome),
		"entry", res.Entry, "signature", res.Name, "attempts", rec.Attempts, "total_ms", time.Since(t0).Milliseconds(), "stopped", agg.Stop)
}
