package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/chitonscan/chitonscan/internal/server"
)

// legacy runs the original single-process prototype (CHITOND_ROLE unset). It is
// deprecated: the two roles replace it.
func legacy() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	cfg, err := server.FromEnv()
	if err != nil {
		log.Error("config", "err", err)
		os.Exit(2)
	}
	if err := cfg.CheckAgainstClamd(); err != nil {
		log.Error("config does not match clamd.conf", "err", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Jobs get their own context so a SIGTERM lets them drain.
	jobCtx, cancelJobs := context.WithCancel(context.Background())
	defer cancelJobs()
	srv, err := server.New(jobCtx, cfg, log)
	if err != nil {
		log.Error("init", "err", err)
		os.Exit(2)
	}
	go srv.PollClamd(jobCtx, 30*time.Second)
	hs := &http.Server{Addr: cfg.Listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		log.Info("shutting down", "grace", cfg.ShutdownGrace)
		sctx, c := context.WithTimeout(context.Background(), 10*time.Second)
		defer c()
		_ = hs.Shutdown(sctx)
	}()
	log.Info("chitond listening", "addr", cfg.Listen, "clamd", cfg.ClamdAddr, "mode", cfg.ScanMode,
		"maxFile", cfg.MaxFileBytes, "chunk", cfg.ChunkSize, "overlap", cfg.ChunkOverlap, "maxTotal", cfg.MaxTotalBytes)
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("serve", "err", err)
		os.Exit(1)
	}
	srv.Wait(cfg.ShutdownGrace)
}
