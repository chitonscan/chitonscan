package queue

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestRetryDelay(t *testing.T) {
	s := &Server{retryDelay: 7 * time.Second}
	cause := errors.New("cause")
	if !errors.Is(&RetryError{Err: cause}, cause) {
		t.Error("a RetryError does not unwrap to its cause")
	}
	if d := s.delay(3, fmt.Errorf("x: %w", ErrNotYet), nil); d != 7*time.Second {
		t.Errorf("not yet: %v", d)
	}
	// Full jitter: anywhere below a ceiling that doubles from 1 s to 1 h, however many retries there have been.
	for retried, most := range map[int]time.Duration{
		0: time.Second, 1: 2 * time.Second, 5: 32 * time.Second, 11: 2048 * time.Second,
		12: time.Hour, 34: time.Hour, 64: time.Hour, 1000: time.Hour,
	} {
		var least, highest = most, time.Duration(0)
		for range 500 {
			d := s.delay(retried, &RetryError{Err: cause}, nil)
			least, highest = min(least, d), max(highest, d)
		}
		if least < 0 || highest >= most || highest < most/2 || least > most/2 {
			t.Errorf("after %d retries: from %v to %v, ceiling %v", retried, least, highest, most)
		}
	}
	// Never less than After, though it passes the hour.
	for _, after := range []time.Duration{time.Minute, 5 * time.Hour} {
		if d := s.delay(0, fmt.Errorf("x: %w", &RetryError{After: after, Err: cause}), nil); d != after {
			t.Errorf("After %v: %v", after, d)
		}
	}
	// Never past Until.
	until := time.Now().Add(time.Minute)
	if d := s.delay(0, &RetryError{After: 5 * time.Hour, Until: until, Err: cause}, nil); d > time.Minute ||
		d < 50*time.Second {
		t.Errorf("Until in a minute: %v", d)
	}
	if d := s.delay(3, &RetryError{After: time.Hour, Until: time.Now().Add(-time.Minute), Err: cause}, nil); d != 0 {
		t.Errorf("Until past: %v", d)
	}
}
