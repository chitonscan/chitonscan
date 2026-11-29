package queue

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// Exceptions for password-protected archives (FR-30). The keys are outside the chiton: prefix on purpose, so that no
// account that works the queue can write an exception: the workers' account may read chitonw: and write only the
// rejection records chitonr:, and the approval console's own account writes chitonw: (see ConsoleACLRules).

// WaiverACLRules are added to the workers' account when exceptions are on: read-only on the exceptions, which a worker
// can look up and never create, and read and write on the rejection records.
const WaiverACLRules = " %R~chitonw:* %RW~chitonr:*"

// ConsoleACLRules are the approval console's account: read and write on the exceptions and the audit stream, read on
// the rejection records, only the commands it needs, and nothing under chiton:.
const ConsoleACLRules = "&* -@all %RW~chitonw:* %R~chitonr:* " +
	"+hset +hgetall +del +scan +ttl +pexpireat +xadd +xrevrange +multi +exec +time +ping"

// RejectionTTL is how long a rejection record lives after the last sight of the archive.
const RejectionTTL = 14 * 24 * time.Hour

// WaiverKey is the key of an exception.
func WaiverKey(scope, sha256 string) string { return "chitonw:" + scope + ":" + sha256 }

// RejectionKey is the key of a rejection record.
func RejectionKey(scope, sha256 string) string { return "chitonr:" + scope + ":" + sha256 }

// WaiverAuditKey is the stream of every grant and revocation.
const WaiverAuditKey = "chitonw:audit"

// Waiver is an exception for one archive and one party, as the console wrote it.
type Waiver struct {
	Ref, Reason, Ack, By string
	At, Expires          time.Time
}

// ParseWaiver reads the fields of an exception.
func ParseWaiver(f map[string]string) (Waiver, bool) {
	if len(f) == 0 {
		return Waiver{}, false
	}
	sec := func(k string) time.Time {
		n, err := strconv.ParseInt(f[k], 10, 64)
		if err != nil || n <= 0 {
			return time.Time{}
		}
		return time.Unix(n, 0)
	}
	return Waiver{Ref: f["ref"], Reason: f["reason"], Ack: f["ack"], By: f["by"], At: sec("at"), Expires: sec("expires")}, true
}

// Honoured reports whether a worker honours the exception at now: it carries the acceptance of a risk statement, it has
// not expired, and its lifetime is no more than max (a longer one was not made by the console, or the operator lowered
// the limit since).
func (w Waiver) Honoured(now time.Time, max time.Duration) bool {
	return w.Ack != "" && !w.At.IsZero() && w.Expires.After(now) && w.Expires.Sub(w.At) <= max
}

// Waiver looks up the exception for scope and digest. ok is false when there is none.
func (q *Valkey) Waiver(ctx context.Context, scope, sha256 string) (w Waiver, ok bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	f, err := q.rdb.HGetAll(ctx, WaiverKey(scope, sha256)).Result()
	if err != nil {
		return Waiver{}, false, q.note(err)
	}
	w, ok = ParseWaiver(f)
	return w, ok, nil
}

// Rejection is what a worker notes about a rejected password-protected archive, so that an approver can find it.
type Rejection struct {
	Name, Repository, Format, Version string
	Entry                             string // the path of the first encrypted entry
}

func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// NoteRejection writes or refreshes the rejection record: first seen, last seen and how many times. It is a note, not
// an authority: a forged one grants nothing.
func (q *Valkey) NoteRejection(ctx context.Context, scope, sha256 string, r Rejection) error {
	_, err := q.call(ctx, "noterejection", RejectionKey(scope, sha256),
		clip(r.Name, 128), clip(r.Repository, 128), clip(r.Format, 128), clip(r.Version, 128), clip(r.Entry, 1024), ms(RejectionTTL))
	return err
}

// ErrNoWaivers is returned by a queue that was not given the exceptions' account.
var ErrNoWaivers = errors.New("queue: exceptions are not enabled")

var _ = redis.Nil
