// Package obs is the observability foundation of chitond: structured logs,
// the metrics registry, and the health, status and metrics endpoints.
package obs

import (
	"context"
	"io"
	"log/slog"
	"strings"
)

// Log events (see the observability page of the design). Every log line has
// time, level, msg, event and role.
const (
	EventJobRejected         = "job.rejected"
	EventJobAdmissionFailed  = "job.admission_failed"
	EventJobFinished         = "job.finished"
	EventJobRequeued         = "job.requeued"
	EventJobBuried           = "job.buried"
	EventJobLeaseLost        = "job.lease_lost"
	EventCallbackUndelivered = "callback.undelivered"
	EventEngineDown          = "engine.down"
	EventEngineUp            = "engine.up"
	EventSignaturesChanged   = "signatures.changed"
	EventValkeyDown          = "valkey.down"
	EventValkeyUp            = "valkey.up"
	EventOpenDestinations    = "config.open_destinations"
	EventValkeyUnbounded     = "valkey.unbounded"
	EventCacheDown           = "cache.down"
	EventCacheUp             = "cache.up"
	EventProcessStarted      = "process.started"
	EventProcessStopping     = "process.stopping"
	EventProcessStopped      = "process.stopped"
)

// Redacted replaces the value of a forbidden attribute.
const Redacted = "[redacted]"

// forbidden are attribute names that must never reach a log line: an artefact
// address, a callback address, a token or a secret (NFR-12). It is a second
// line of defence; the code does not pass these in the first place.
var forbidden = map[string]bool{
	"artifacturl": true, "artefacturl": true, "callbackurl": true, "url": true,
	"token": true, "secret": true, "password": true, "credentials": true, "authorization": true,
}

// ParseLevel reads a CHITOND_LOG_LEVEL value.
func ParseLevel(s string) (slog.Level, bool) {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug, true
	case "info":
		return slog.LevelInfo, true
	case "warn":
		return slog.LevelWarn, true
	case "error":
		return slog.LevelError, true
	}
	return slog.LevelInfo, false
}

// NewLogger returns a JSON logger writing one object per line to w, with the
// role on every line and forbidden attributes redacted.
func NewLogger(w io.Writer, level slog.Level, role string) *slog.Logger {
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if forbidden[strings.ToLower(a.Key)] {
				return slog.String(a.Key, Redacted)
			}
			return a
		},
	})
	return slog.New(h).With("role", role)
}

// Event logs an event at a level. The event name is also the message, so every
// line has both.
func Event(ctx context.Context, log *slog.Logger, level slog.Level, event string, args ...any) {
	log.Log(ctx, level, event, append([]any{"event", event}, args...)...)
}
