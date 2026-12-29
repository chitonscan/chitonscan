package main

import (
	"context"
	"log/slog"
	"math"
	"time"

	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// backlogSource is the queue library's statistics of the scanning queues.
type backlogSource interface {
	Backlog(ctx context.Context) (queue.Backlog, error)
}

// rateSource is the requests per second all ingress pods answer.
type rateSource interface {
	PerSecond(ctx context.Context) (float64, error)
}

// copiesSource is how many tasks the copy queue holds.
type copiesSource interface {
	Copies(ctx context.Context) (int, error)
}

// addIngressFigures adds the sections of /status that autoscaling reads: queue, demand, copies and
// requestsPerSecond. A figure that cannot be read is null, and the error is logged.
func addIngressFigures(server *obs.Server, backlog backlogSource, copies copiesSource, rate rateSource, slots int,
	log *slog.Logger) {
	server.AddStatus("queue", queueFigure(backlog, log))
	server.AddStatus("demand", demandFigure(backlog, slots, log))
	server.AddStatus("copies", copiesFigure(copies, log))
	server.AddStatus("requestsPerSecond", rateFigure(rate, log))
}

// figureTimeout bounds what a read of /status asks of Valkey.
const figureTimeout = 5 * time.Second

func queueFigure(src backlogSource, log *slog.Logger) func() any {
	return func() any {
		ctx, cancel := context.WithTimeout(context.Background(), figureTimeout)
		defer cancel()
		b, err := src.Backlog(ctx)
		if err != nil {
			log.Error("status: reading the queues", "err", err)
			return nil
		}
		return map[string]any{"waiting": b.Waiting, "running": b.Running,
			"oldestWaitSeconds": math.Round(b.OldestWait.Seconds()*1000) / 1000}
	}
}

func demandFigure(src backlogSource, slots int, log *slog.Logger) func() any {
	return func() any {
		ctx, cancel := context.WithTimeout(context.Background(), figureTimeout)
		defer cancel()
		b, err := src.Backlog(ctx)
		if err != nil {
			log.Error("status: reading the queues", "err", err)
			return nil
		}
		return b.Demand(slots)
	}
}

func copiesFigure(src copiesSource, log *slog.Logger) func() any {
	return func() any {
		ctx, cancel := context.WithTimeout(context.Background(), figureTimeout)
		defer cancel()
		n, err := src.Copies(ctx)
		if err != nil {
			log.Error("status: reading the copy queue", "err", err)
			return nil
		}
		return n
	}
}

func rateFigure(src rateSource, log *slog.Logger) func() any {
	return func() any {
		ctx, cancel := context.WithTimeout(context.Background(), figureTimeout)
		defer cancel()
		n, err := src.PerSecond(ctx)
		if err != nil {
			log.Error("status: reading the request counters", "err", err)
			return nil
		}
		return n
	}
}
