package identity

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

// Failed attempts are counted in Valkey, so that every web pod shares the counts. Nobody is ever locked out: a source
// is refused after sourceLimit failures within the window, and failures against a name only add a delay.
const (
	sourceLimit = 5
	window      = 15 * time.Minute
	firstDelay  = time.Second
	maxDelay    = 30 * time.Second
)

func srcKey(source string) string { return "chiton:auth:src:" + source }
func userKey(name string) string  { return "chiton:auth:user:" + normalUser(name) }

func (s *Service) count(ctx context.Context, key string) (int64, error) {
	n, err := s.vk.Get(ctx, key).Int64()
	if errors.Is(err, redis.Nil) {
		return 0, nil
	}
	if err != nil {
		return 0, unavailable(err)
	}
	return n, nil
}

// bump adds one to a failure count that expires after the window from its first failure. The key is created at 0
// with its expiry first, so a crash between the two commands leaves a count that still expires.
func (s *Service) bump(ctx context.Context, key string) error {
	if err := s.vk.SetNX(ctx, key, 0, window).Err(); err != nil {
		return unavailable(err)
	}
	if err := s.vk.Incr(ctx, key).Err(); err != nil {
		return unavailable(err)
	}
	return nil
}

// allowed is ErrThrottled when the source has failed too often, and ErrUnavailable when that cannot be known: a
// password or a code is then not checked at all.
func (s *Service) allowed(ctx context.Context, source string) error {
	n, err := s.count(ctx, srcKey(source))
	if err != nil {
		return err
	}
	if n >= sourceLimit {
		return ErrThrottled
	}
	return nil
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

// userDelay is the delay owed by the username as it is now.
func (s *Service) userDelay(ctx context.Context, username string) (time.Duration, error) {
	n, err := s.count(ctx, userKey(username))
	return delayFor(n), err
}

// failed counts a failed attempt against the username and, when there is one, the source.
func (s *Service) failed(ctx context.Context, source, username string) error {
	if source != "" {
		if err := s.bump(ctx, srcKey(source)); err != nil {
			return err
		}
	}
	return s.bump(ctx, userKey(username))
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
