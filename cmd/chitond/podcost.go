package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/kube"
	"github.com/chitonscan/chitonscan/internal/worker"
)

// serviceAccountDir is where the chart mounts the worker's token, CA, namespace and pod name.
const serviceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// podCostPart is the worker's pod-deletion cost as a part of the role, or nil when this pod has no service account or
// does not know its own name, as in compose and anywhere outside a cluster: then it logs once and the worker runs as
// before.
func podCostPart(log *slog.Logger, dir string, env func(string) string, busy func() int) part {
	client, err := kube.Open(dir, env)
	if err != nil {
		if errors.Is(err, kube.ErrNotInCluster) {
			log.Info("worker: the pod-deletion cost is off, as this pod has no service account")
		} else {
			log.Warn("worker: the pod-deletion cost is off", "err", err)
		}
		return nil
	}
	cost := &worker.PodCost{Setter: client, Log: log, Check: config.CostCheck, Interval: config.CostInterval,
		Now: time.Now}
	return func(ctx context.Context) error { return cost.Run(ctx, busy) }
}
