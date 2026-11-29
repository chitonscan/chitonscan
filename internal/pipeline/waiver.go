package pipeline

import (
	"context"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// Exceptions for password-protected archives (FR-30, scan pipeline step 4a). By default every such archive is
// rejected. With CHITOND_WAIVERS on, an approver can accept one, on record: the exact bytes, for one consumer, for a
// limited time. An excepted job changes only what happens when an encrypted archive is found.

// AcceptedID is the vulnId of the finding of an archive passed on under an exception.
const AcceptedID = "ChitonScan.EncryptedArchiveAccepted"

// WaiverStore looks up an exception. The queue's Valkey is one.
type WaiverStore interface {
	Waiver(ctx context.Context, scope, sha256 string) (queue.Waiver, bool, error)
}

// Acceptance is what a result carries when an encrypted archive was passed on under an exception, so that the worker
// can log and count it.
type Acceptance struct{ Ref, By string }

// acceptedSeverity is the higher of medium and the not-opened policy's severity, so that a strict deployment
// can still make it critical, and no other policy lowers it.
func acceptedSeverity(notOpenedPolicy string) string {
	if notOpenedSeverity(notOpenedPolicy) == "critical" {
		return "critical"
	}
	return "medium"
}

// waiverLookupBound limits the lookup, as the cache's calls are limited.
const waiverLookupBound = time.Second

// lookupException is step 4a. It runs only when exceptions are on, and the job is excepted only if the record exists,
// carries an acceptance of the risk statement, has not expired and lasts no longer than the limit. A record that is
// missing or unreadable means not excepted: the failure is in the safe direction.
func (r *run) lookupException(ctx context.Context) {
	cfg := r.p.Cfg
	if !cfg.Waivers || r.p.Waivers == nil || r.job.Scope == "" || r.res.SHA256 == "" {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, waiverLookupBound)
	defer cancel()
	w, ok, err := r.p.Waivers.Waiver(cctx, r.job.Scope, r.res.SHA256)
	if err != nil || !ok {
		return
	}
	if !w.Honoured(r.p.now(), time.Duration(cfg.WaiverMaxDays)*24*time.Hour) {
		return
	}
	r.exception = &w
}

var _ = config.Worker{}
