// Command chitond is the ChitonScan server. It runs in one of two roles, chosen
// by CHITOND_ROLE: ingress, which authenticates and admits jobs, and worker,
// which fetches, scans and calls back. With CHITOND_ROLE unset it runs the
// original single-process prototype, which is deprecated and will be removed.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/chitonscan/chitonscan/internal/app"
)

func main() {
	if os.Getenv("CHITOND_ROLE") == "" {
		legacy()
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// The error has been logged, naming the rule that was broken.
	if err := app.Run(ctx, os.Getenv, app.Options{}); err != nil {
		os.Exit(1)
	}
}
