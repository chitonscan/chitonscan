package main

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/sync/errgroup"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/db"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// part is something a role runs in the background until ctx ends.
type part func(ctx context.Context) error

// role is what a role adds to what every role starts.
type role struct {
	parts []part // stop when told to stop, each in its own way
	// rest keep running until every part has returned: what a draining part still needs.
	rest  []part
	ready func(ctx context.Context) error // beyond the configuration; nil for none
}

// serve starts a server role and runs it until ctx ends or one of its parts fails.
func serve(ctx context.Context, e env) error {
	if !slices.Contains([]config.Role{config.RoleIngress, config.RoleWorker, config.RoleWeb, config.RoleCopy}, e.role) {
		return fmt.Errorf("CHITOND_ROLE is %q: chitond with no command starts ingress, worker, web or copy", e.role)
	}
	dep, log, pool, err := e.open(ctx, true)
	if err != nil {
		return err
	}
	defer pool.Close()
	vk, err := queue.NewValkey(dep)
	if err != nil {
		return err
	}
	defer func() { _ = vk.Close() }()

	notifier := db.NewConfigNotifier(dep.Database.URLFile, log)
	defer notifier.Close()
	reloader := config.NewReloader(e.role, dep, db.NewConfigSource(pool), notifier, log)

	server := obs.NewServer(string(e.role), dep.TLS.CertFile, dep.TLS.KeyFile, log)
	server.AddStatus("config", func() any { return reloader.Status() })

	var r role
	deps := shared{dep: dep, log: log, pool: pool, valkey: vk, config: reloader, server: server, pod: e.pod}
	switch e.role {
	case config.RoleIngress:
		r, err = ingressRole(deps)
	case config.RoleWorker:
		r, err = workerRole(deps, config.ClamdConfigDir)
	case config.RoleWeb:
		r, err = webRole(deps)
	case config.RoleCopy:
		r, err = copyRole(deps)
	}
	if err != nil {
		return err
	}

	// The health server and r.rest outlive ctx, until the parts have returned.
	restCtx, stopRest := context.WithCancel(context.WithoutCancel(ctx))
	defer stopRest()
	g, gctx := errgroup.WithContext(ctx)
	server.SetReady(func() error {
		switch {
		case gctx.Err() != nil:
			return errors.New("stopping")
		case reloader.Current() == nil:
			return errors.New("no configuration yet")
		case r.ready != nil:
			return r.ready(gctx)
		}
		return nil
	})
	rest, restFailed := errgroup.WithContext(restCtx)
	rest.Go(func() error { return server.Run(restFailed) })
	// A part of the rest that fails stops the others too.
	g.Go(func() error {
		select {
		case <-restFailed.Done():
			if restCtx.Err() == nil {
				return errors.New("a part the others need has failed")
			}
		case <-gctx.Done():
		}
		return nil
	})
	g.Go(func() error {
		if err := reloader.Start(gctx); err != nil {
			if ctx.Err() != nil {
				return nil // stopped before the first snapshot
			}
			return err
		}
		log.Info("configuration loaded")
		rest.Go(func() error {
			reloader.Run(restFailed)
			return nil
		})
		for _, p := range r.rest {
			rest.Go(func() error { return p(restFailed) })
		}
		for _, p := range r.parts {
			g.Go(func() error { return p(gctx) })
		}
		return nil
	})
	log.Info("started")
	err = g.Wait()
	stopRest()
	err = errors.Join(rest.Wait(), err)
	log.Info("stopped")
	return err
}
