package console

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/redis/go-redis/v9"
)

// Store is what the console keeps in Valkey: the exceptions (which only the console writes), the audit stream, and the
// rejection records that workers leave (which it only reads).
type Store interface {
	Ping(ctx context.Context) error
	Rejections(ctx context.Context, limit int) ([]Rejection, error)
	Rejection(ctx context.Context, scope, sha string) (Rejection, bool, error)
	Exceptions(ctx context.Context) ([]Exception, error)
	Exception(ctx context.Context, scope, sha string) (Exception, bool, error)
	Audit(ctx context.Context, limit int) ([]AuditEntry, error)
	// Grant writes the exception and its audit entry together.
	Grant(ctx context.Context, g Grant) (Exception, error)
	// Revoke removes the exception and writes the audit entry together; false means there was none.
	Revoke(ctx context.Context, scope, sha, by, reason string) (bool, error)
}

// Rejection is a note a worker left about a password-protected archive that it rejected.
type Rejection struct {
	Scope, SHA256                     string
	Name, Repository, Format, Version string
	Entry                             string
	At, Last                          time.Time
	Seen                              int64
}

// Exception is an accepted archive, as the console wrote it.
type Exception struct {
	Scope, SHA256, Ref, Reason, Ack, By string
	At, Expires                         time.Time
}

// Grant is what an approver asked for, already checked.
type Grant struct {
	Scope, SHA256, Ref, Reason, By string
	Days                           int
}

// AuditEntry is one grant or revocation.
type AuditEntry struct {
	ID, Action, Scope, SHA256, Ref, Reason, By string
	At                                         time.Time
	Days                                       string
}

// ValkeyStore is the Store over the console's own account.
type ValkeyStore struct{ rdb *redis.Client }

// NewValkeyStore wraps a connection made as the account chitonscan-console.
func NewValkeyStore(rdb *redis.Client) *ValkeyStore { return &ValkeyStore{rdb: rdb} }

var _ Store = (*ValkeyStore)(nil)

// Ping implements Store.
func (s *ValkeyStore) Ping(ctx context.Context) error { return s.rdb.Ping(ctx).Err() }

// scan lists the keys that match, a page at a time.
func (s *ValkeyStore) scan(ctx context.Context, match string, max int) ([]string, error) {
	var keys []string
	var cursor uint64
	for {
		ks, next, err := s.rdb.Scan(ctx, cursor, match, 200).Result()
		if err != nil {
			return nil, err
		}
		keys = append(keys, ks...)
		if next == 0 || len(keys) >= max {
			return keys, nil
		}
		cursor = next
	}
}

// split takes {scope}:{sha256} from a key's end: a scope may itself hold a colon (api:name).
func split(key, prefix string) (scope, sha string, ok bool) {
	rest := strings.TrimPrefix(key, prefix)
	i := strings.LastIndex(rest, ":")
	if i <= 0 || i == len(rest)-1 {
		return "", "", false
	}
	return rest[:i], rest[i+1:], true
}

func unix(f map[string]string, k string) time.Time {
	n, err := strconv.ParseInt(f[k], 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}
	}
	return time.Unix(n, 0)
}

func rejection(scope, sha string, f map[string]string) Rejection {
	seen, _ := strconv.ParseInt(f["seen"], 10, 64)
	return Rejection{Scope: scope, SHA256: sha, Name: f["name"], Repository: f["repository"], Format: f["format"], Version: f["version"],
		Entry: f["entry"], At: unix(f, "at"), Last: unix(f, "last"), Seen: seen}
}

// Rejections implements Store: the newest, by when they were last seen.
func (s *ValkeyStore) Rejections(ctx context.Context, limit int) ([]Rejection, error) {
	keys, err := s.scan(ctx, "chitonr:*", 5000)
	if err != nil {
		return nil, err
	}
	var out []Rejection
	for _, k := range keys {
		scope, sha, ok := split(k, "chitonr:")
		if !ok {
			continue
		}
		f, err := s.rdb.HGetAll(ctx, k).Result()
		if err != nil {
			return nil, err
		}
		if len(f) > 0 {
			out = append(out, rejection(scope, sha, f))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// Rejection implements Store.
func (s *ValkeyStore) Rejection(ctx context.Context, scope, sha string) (Rejection, bool, error) {
	f, err := s.rdb.HGetAll(ctx, queue.RejectionKey(scope, sha)).Result()
	if err != nil || len(f) == 0 {
		return Rejection{}, false, err
	}
	return rejection(scope, sha, f), true, nil
}

func exception(scope, sha string, f map[string]string) Exception {
	return Exception{Scope: scope, SHA256: sha, Ref: f["ref"], Reason: f["reason"], Ack: f["ack"], By: f["by"], At: unix(f, "at"), Expires: unix(f, "expires")}
}

// Exceptions implements Store.
func (s *ValkeyStore) Exceptions(ctx context.Context) ([]Exception, error) {
	keys, err := s.scan(ctx, "chitonw:*", 5000)
	if err != nil {
		return nil, err
	}
	var out []Exception
	for _, k := range keys {
		if k == queue.WaiverAuditKey {
			continue
		}
		scope, sha, ok := split(k, "chitonw:")
		if !ok {
			continue
		}
		f, err := s.rdb.HGetAll(ctx, k).Result()
		if err != nil {
			return nil, err
		}
		if len(f) > 0 {
			out = append(out, exception(scope, sha, f))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	return out, nil
}

// Exception implements Store.
func (s *ValkeyStore) Exception(ctx context.Context, scope, sha string) (Exception, bool, error) {
	f, err := s.rdb.HGetAll(ctx, queue.WaiverKey(scope, sha)).Result()
	if err != nil || len(f) == 0 {
		return Exception{}, false, err
	}
	return exception(scope, sha, f), true, nil
}

// auditMax is how long the audit stream is kept.
const auditMax = 100000

// Grant implements Store: the exception and its audit entry in one transaction, with the time from the server.
func (s *ValkeyStore) Grant(ctx context.Context, g Grant) (Exception, error) {
	t, err := s.rdb.Time(ctx).Result()
	if err != nil {
		return Exception{}, err
	}
	at := t.Unix()
	expires := at + int64(g.Days)*86400
	key := queue.WaiverKey(g.Scope, g.SHA256)
	_, err = s.rdb.TxPipelined(ctx, func(p redis.Pipeliner) error {
		p.HSet(ctx, key, "ref", g.Ref, "reason", g.Reason, "ack", RiskVersion, "by", g.By, "at", at, "expires", expires)
		p.PExpireAt(ctx, key, time.Unix(expires, 0))
		p.XAdd(ctx, &redis.XAddArgs{Stream: queue.WaiverAuditKey, MaxLen: auditMax, Approx: true, Values: map[string]any{
			"action": "grant", "scope": g.Scope, "sha256": g.SHA256, "ref": g.Ref, "reason": g.Reason, "ack": RiskVersion, "by": g.By,
			"at": at, "expires": expires, "days": g.Days,
		}})
		return nil
	})
	if err != nil {
		return Exception{}, err
	}
	return Exception{Scope: g.Scope, SHA256: g.SHA256, Ref: g.Ref, Reason: g.Reason, Ack: RiskVersion, By: g.By, At: time.Unix(at, 0), Expires: time.Unix(expires, 0)}, nil
}

// Revoke implements Store.
func (s *ValkeyStore) Revoke(ctx context.Context, scope, sha, by, reason string) (bool, error) {
	t, err := s.rdb.Time(ctx).Result()
	if err != nil {
		return false, err
	}
	key := queue.WaiverKey(scope, sha)
	var n *redis.IntCmd
	_, err = s.rdb.TxPipelined(ctx, func(p redis.Pipeliner) error {
		n = p.Del(ctx, key)
		p.XAdd(ctx, &redis.XAddArgs{Stream: queue.WaiverAuditKey, MaxLen: auditMax, Approx: true, Values: map[string]any{
			"action": "revoke", "scope": scope, "sha256": sha, "reason": reason, "by": by, "at": t.Unix(),
		}})
		return nil
	})
	if err != nil {
		return false, err
	}
	return n.Val() > 0, nil
}

// Audit implements Store: newest first.
func (s *ValkeyStore) Audit(ctx context.Context, limit int) ([]AuditEntry, error) {
	msgs, err := s.rdb.XRevRangeN(ctx, queue.WaiverAuditKey, "+", "-", int64(limit)).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return nil, err
	}
	var out []AuditEntry
	for _, m := range msgs {
		v := func(k string) string { s, _ := m.Values[k].(string); return s }
		at, _ := strconv.ParseInt(v("at"), 10, 64)
		out = append(out, AuditEntry{ID: m.ID, Action: v("action"), Scope: v("scope"), SHA256: v("sha256"), Ref: v("ref"), Reason: v("reason"),
			By: v("by"), At: time.Unix(at, 0), Days: v("days")})
	}
	return out, nil
}

var _ = fmt.Sprint
