package web

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// keepaliveEvery is how often an event stream writes a comment, checks that its session is still valid (without
// using it) and re-reads its user's groups.
const keepaliveEvery = 15 * time.Second

// dedupeFor is how long the same event is not repeated to a stream.
const dedupeFor = 5 * time.Second

// hub is the one Valkey subscription a web pod keeps. It hands each message, in memory, to the streams that may have
// it: those of the user whose channel it came on, of the users who may view the group whose channel it came on, and of
// administrators, who see every scan.
type hub struct {
	rdb *redis.Client
	log *slog.Logger

	mu   sync.Mutex
	subs map[*subscriber]struct{}
}

type subscriber struct {
	userID string
	all    bool // an administrator's
	ch     chan queue.Event

	mu     sync.Mutex
	groups map[string]bool
	recent map[queue.Event]time.Time // when each event was last handed on: one that comes on two channels is one
}

func newHub(rdb *redis.Client, log *slog.Logger) *hub {
	return &hub{rdb: rdb, log: log, subs: map[*subscriber]struct{}{}}
}

func (s *subscriber) setGroups(groups []string) {
	m := make(map[string]bool, len(groups))
	for _, g := range groups {
		m[g] = true
	}
	s.mu.Lock()
	s.groups = m
	s.mu.Unlock()
}

// first reports whether e has not been handed on lately. A scan's event goes to its user's channel and its group's, and
// a user who is on both would otherwise hear it twice.
func (s *subscriber) first(e queue.Event, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for old, at := range s.recent {
		if now.Sub(at) > dedupeFor {
			delete(s.recent, old)
		}
	}
	if _, seen := s.recent[e]; seen {
		return false
	}
	s.recent[e] = now
	return true
}

func (s *subscriber) wants(kind, id string) bool {
	if s.all {
		return true
	}
	if kind == "user" {
		return id == s.userID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.groups[id]
}

func (h *hub) add(userID string, all bool, groups []string) *subscriber {
	s := &subscriber{userID: userID, all: all, ch: make(chan queue.Event, 64), recent: map[queue.Event]time.Time{}}
	s.setGroups(groups)
	h.mu.Lock()
	h.subs[s] = struct{}{}
	h.mu.Unlock()
	return s
}

func (h *hub) remove(s *subscriber) {
	h.mu.Lock()
	delete(h.subs, s)
	h.mu.Unlock()
}

// run subscribes to every event channel and delivers until ctx ends. The client reconnects by itself if Valkey goes
// away, so a Valkey that is down is not an error: the streams then simply hear nothing.
func (h *hub) run(ctx context.Context) error {
	ps := h.rdb.PSubscribe(ctx, queue.EventPattern)
	defer func() { _ = ps.Close() }()
	ch := ps.Channel()
	for {
		select {
		case <-ctx.Done():
			return nil
		case m, ok := <-ch:
			if !ok {
				return nil
			}
			h.deliver(m)
		}
	}
}

func (h *hub) deliver(m *redis.Message) {
	kind, id, ok := queue.ParseChannel(m.Channel)
	if !ok {
		return
	}
	var e queue.Event
	if err := json.Unmarshal([]byte(m.Payload), &e); err != nil || e.ScanID == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs {
		if !s.wants(kind, id) || !s.first(e, time.Now()) {
			continue
		}
		select {
		case s.ch <- e:
		default: // a stream that is not reading loses events; its page refetches when it reconnects
		}
	}
}

// streamEvents is GET /ui/api/events: server-sent events for the user's scans and their groups', or for an
// administrator every scan's. It ends when the user's groups or administrator flag change, so that the browser
// reconnects with what the user may see now.
func (s *Server) streamEvents(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	groups, err := s.Identity.ViewableGroups(r.Context(), p)
	if err != nil {
		return fromIdentity(err)
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{}) // a stream has no deadline
	sub := s.events.add(p.UserID, p.IsAdmin, groups)
	defer s.events.remove(sub)

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if _, err := fmt.Fprint(w, ": open\n\n"); err != nil || rc.Flush() != nil {
		return nil
	}
	tick := time.NewTicker(s.keepalive)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return nil
		case <-s.stopping:
			return nil
		case e := <-sub.ch:
			b, _ := json.Marshal(e)
			if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil || rc.Flush() != nil {
				return nil
			}
		case <-tick.C:
			current, err := s.Identity.SessionValid(r)
			if err != nil {
				return nil // the session ended, or the user was disabled: the stream ends with it
			}
			if current.IsAdmin != p.IsAdmin {
				return nil // the next connection has what the user may see now
			}
			now, err := s.Identity.ViewableGroups(r.Context(), p)
			if err == nil && !slices.Equal(now, groups) {
				return nil // the next connection has the new set
			}
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil || rc.Flush() != nil {
				return nil
			}
		}
	}
}
