package queue

import (
	"context"
	"strconv"
	"time"
)

// IngressRateTTL is how long one ingress replica's rate lives without a refresh, so a replica that stops drops out of the sum.
const IngressRateTTL = 30 * time.Second

func ingressRateKey(pod string) string { return "chiton:ing:" + pod }

// SetIngressRate records one ingress replica's requests per second over the last 15 seconds.
func (q *Valkey) SetIngressRate(ctx context.Context, pod string, perSecond float64) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return q.note(q.rdb.Set(ctx, ingressRateKey(pod), strconv.FormatFloat(perSecond, 'f', 3, 64), IngressRateTTL).Err())
}

// IngressRates adds up the rates every live ingress replica has recorded, and counts the replicas.
func (q *Valkey) IngressRates(ctx context.Context) (perSecond float64, replicas int, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	iter := q.rdb.Scan(ctx, 0, ingressRateKey("*"), 100).Iterator()
	for iter.Next(ctx) {
		v, err := q.rdb.Get(ctx, iter.Val()).Result()
		if err != nil {
			continue // expired between the scan and the read
		}
		if r, err := strconv.ParseFloat(v, 64); err == nil {
			perSecond += r
			replicas++
		}
	}
	if err := iter.Err(); err != nil {
		return 0, 0, q.note(err)
	}
	return perSecond, replicas, nil
}
