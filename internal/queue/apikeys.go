package queue

import (
	"context"
	"encoding/json"
	"strconv"
	"time"
)

// APIKeyPrefix is the start of every key in the mirror of usable API keys that the admin console keeps. A worker can only read it.
const APIKeyPrefix = "chitona:"

// APIKey is a usable API key of a service account, as the admin console mirrors it.
type APIKey struct {
	ID          string   // the key's id, safe to log
	Name        string   // the service account's name
	Groups      []string // the service account's groups
	User        string   // its user label, if any
	Concurrency int      // the most direct scans it may run at once on one worker
}

// GetAPIKey reads the mirror entry of the key whose SHA-256, in hexadecimal, is sum. ok is false when there is none: an unknown,
// revoked or expired key, or a service account that is disabled.
func (q *Valkey) GetAPIKey(ctx context.Context, sum string) (k APIKey, ok bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	f, err := q.rdb.HGetAll(ctx, APIKeyPrefix+sum).Result()
	if err != nil {
		return APIKey{}, false, q.note(err)
	}
	if len(f) == 0 || f["name"] == "" || f["id"] == "" {
		return APIKey{}, false, nil
	}
	k = APIKey{ID: f["id"], Name: f["name"], User: f["user"]}
	if g := f["groups"]; g != "" {
		if json.Unmarshal([]byte(g), &k.Groups) != nil {
			return APIKey{}, false, nil // a broken entry is no key
		}
	}
	k.Concurrency, _ = strconv.Atoi(f["concurrency"])
	return k, true, nil
}
