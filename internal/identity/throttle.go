package identity

import (
	"context"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

// Failed attempts are counted in Valkey, so that every web pod shares the counts. Nobody is ever locked out: a source
// is refused after sourceLimit failures within the window from the first, and failures against a name, kept until the
// window after the last, only add a delay. An attempt
// is counted before it is judged and taken back unless it fails, so that requests arriving together cannot all be let
// through on the same count.
const (
	sourceLimit = 5
	window      = 15 * time.Minute
	firstDelay  = time.Second
	maxDelay    = 30 * time.Second
)

func srcKey(source string) string { return "chiton:auth:src:" + source }
func userKey(name string) string  { return "chiton:auth:user:" + normalUser(name) }

// takeBack takes one from a count. A count that has expired meanwhile is not made anew: it would never expire.
var takeBack = redis.NewScript(`if tonumber(redis.call('GET', KEYS[1]) or '0') > 0 then redis.call('DECR', KEYS[1]) end
return 0`)

// add adds one to a count, which expires after the window if this makes it, and returns the count with it.
func (s *Service) add(ctx context.Context, key string) (int64, error) {
	var n *redis.IntCmd
	// One transaction, so that the count never exists without its expiry.
	if _, err := s.vk.TxPipelined(ctx, func(p redis.Pipeliner) error {
		p.SetNX(ctx, key, 0, window)
		n = p.Incr(ctx, key)
		return nil
	}); err != nil {
		return 0, unavailable(err)
	}
	return n.Val(), nil
}

// attempt is one password or code being judged: what was counted for it is taken back unless it fails.
type attempt struct {
	s       *Service
	counted []string
	failed  bool
}

func (a *attempt) count(ctx context.Context, key string) (int64, error) {
	n, err := a.s.add(ctx, key)
	if err == nil {
		a.counted = append(a.counted, key)
	}
	return n, err
}

// fromSource counts the attempt against its source, and is ErrThrottled when the source has used its attempts. When
// that cannot be known the error is ErrUnavailable: a password or a code is then not checked at all.
func (a *attempt) fromSource(ctx context.Context, source string) error {
	if source == "" {
		return nil
	}
	n, err := a.count(ctx, srcKey(source))
	if err != nil {
		return err
	}
	if n > sourceLimit {
		return ErrThrottled
	}
	return nil
}

// forUser counts the attempt against the username, and returns the delay before answering it, from the failures and
// the attempts still being judged that came before.
func (a *attempt) forUser(ctx context.Context, username string) (time.Duration, error) {
	n, err := a.count(ctx, userKey(username))
	return delayFor(n - 1), err
}

// fail records that the attempt failed: what was counted for it is kept, and the username's count now lasts the window
// from this, its latest failure.
func (a *attempt) fail(ctx context.Context, username string) error {
	a.failed = true
	return a.s.lastFailure(ctx, username)
}

// end takes back what was counted, unless the attempt failed. It is deferred, and runs even when ctx has ended.
func (a *attempt) end(ctx context.Context) {
	if a.failed {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	for _, key := range a.counted {
		// A count that cannot be taken back expires with its window.
		_ = takeBack.Run(ctx, a.s.vk, []string{key}).Err()
	}
}

// delayFor is the delay before answering a username with that many recent failures: 1 s, doubling, at most 30 s.
func delayFor(failures int64) time.Duration {
	if failures <= 0 {
		return 0
	}
	d := firstDelay
	for i := int64(1); i < failures && d < maxDelay; i++ {
		d *= 2
	}
	return min(d, maxDelay)
}

// lastFailure sets the username's count to expire the window from now. A count that expired while the attempt was being
// judged is made anew, holding this failure. It is not left undone when ctx has ended.
func (s *Service) lastFailure(ctx context.Context, username string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	key := userKey(username)
	if _, err := s.vk.TxPipelined(ctx, func(p redis.Pipeliner) error {
		p.SetNX(ctx, key, 1, window)
		p.Expire(ctx, key, window)
		return nil
	}); err != nil {
		return unavailable(err)
	}
	return nil
}

// failed counts a failed attempt against the username, where nothing is checked first.
func (s *Service) failed(ctx context.Context, username string) error {
	if _, err := s.add(ctx, userKey(username)); err != nil {
		return err
	}
	return s.lastFailure(ctx, username)
}

// wait is the delay before answering.
func (s *Service) wait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	return s.sleep(ctx, d)
}

// useStep marks a TOTP step as used by the user; false if it already was.
func (s *Service) useStep(ctx context.Context, userID string, step uint64) (bool, error) {
	ok, err := s.vk.SetNX(ctx, "chiton:auth:totp:"+userID+":"+strconv.FormatUint(step, 10), 1, 90*time.Second).Result()
	if err != nil {
		return false, unavailable(err)
	}
	return ok, nil
}
