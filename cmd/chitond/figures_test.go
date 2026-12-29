package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/queue"
)

type fakeBacklog struct {
	b      queue.Backlog
	err    error
	copies int
}

func (f fakeBacklog) Backlog(context.Context) (queue.Backlog, error) { return f.b, f.err }

func (f fakeBacklog) Copies(context.Context) (int, error) { return f.copies, f.err }

type fakeRate struct {
	n   float64
	err error
}

func (f fakeRate) PerSecond(context.Context) (float64, error) { return f.n, f.err }

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestIngressFigures(t *testing.T) {
	src := fakeBacklog{b: queue.Backlog{Waiting: 12, Running: 4, OldestWait: 3200 * time.Millisecond}}
	if got, want := asJSON(t, queueFigure(src, quiet())()),
		`{"oldestWaitSeconds":3.2,"running":4,"waiting":12}`; got != want {
		t.Errorf("queue: %s, want %s", got, want)
	}
	if got := asJSON(t, demandFigure(src, 2, quiet())()); got != "8" {
		t.Errorf("demand: %s, want 8", got)
	}
	if got := asJSON(t, copiesFigure(fakeBacklog{copies: 1}, quiet())()); got != "1" {
		t.Errorf("copies: %s, want 1", got)
	}
	if got := asJSON(t, rateFigure(fakeRate{n: 41.5}, quiet())()); got != "41.5" {
		t.Errorf("requestsPerSecond: %s, want 41.5", got)
	}
}

func TestIngressFiguresAreNullWhenTheyCannotBeRead(t *testing.T) {
	down := errors.New("valkey is down")
	for name, got := range map[string]any{
		"queue":             queueFigure(fakeBacklog{err: down}, quiet())(),
		"demand":            demandFigure(fakeBacklog{err: down}, 2, quiet())(),
		"copies":            copiesFigure(fakeBacklog{err: down}, quiet())(),
		"requestsPerSecond": rateFigure(fakeRate{err: down}, quiet())(),
	} {
		if s := asJSON(t, got); s != "null" {
			t.Errorf("%s: %s, want null", name, s)
		}
	}
}
