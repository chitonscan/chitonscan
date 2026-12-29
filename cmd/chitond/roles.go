package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/chitonscan/chitonscan/internal/blocklist"
	"github.com/chitonscan/chitonscan/internal/cache"
	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/crypt"
	"github.com/chitonscan/chitonscan/internal/db"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/fetch"
	"github.com/chitonscan/chitonscan/internal/frontdoor"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/netguard"
	"github.com/chitonscan/chitonscan/internal/notify"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
	"github.com/chitonscan/chitonscan/internal/store"
	"github.com/chitonscan/chitonscan/internal/web"
	"github.com/chitonscan/chitonscan/internal/worker"
)

// shared is what every role has, for building its parts.
type shared struct {
	dep    *config.Deployment
	log    *slog.Logger
	pool   *pgxpool.Pool
	valkey *redis.Client
	config *config.Reloader
	server *obs.Server
	pod    string
}

// probeTimeout bounds what a readiness probe asks of a dependency.
const probeTimeout = 2 * time.Second

// ingressRole is the /v1 API.
func ingressRole(s shared) (role, error) {
	st, err := store.New(s.dep)
	if err != nil {
		return role{}, err
	}
	guard, err := netguard.New(s.dep)
	if err != nil {
		return role{}, err
	}
	qc := queue.NewClient(s.valkey)
	rate := queue.NewRate(s.valkey, s.log)
	front := frontdoor.New(frontdoor.Deps{
		Addresses: guard,
		Locations: storage.New(storage.Deps{Config: s.config.Current, CredentialsDir: s.dep.Storage.CredentialsDir,
			Log: s.log}),
		Auth: identity.New(identity.Deps{Pool: s.pool, Valkey: s.valkey, Crypt: crypt.New(s.dep.Encryption.KeyFile),
			Role: config.RoleIngress, Config: s.config.Current, Log: s.log}),
		Queue:      qc,
		Records:    records.New(s.pool),
		Store:      st,
		Config:     s.config.Current,
		UploadsMax: s.dep.Ingress.UploadsMax,
		Outermost:  rate.Middleware,
		Log:        s.log,
	})
	mountMetadefender(front, func() config.Settings { return s.config.Current().Settings })
	addIngressFigures(s.server, qc, qc, rate, s.dep.Worker.Slots, s.log)
	return role{
		parts: []part{
			func(ctx context.Context) error {
				return front.Run(ctx, config.Listen, s.dep.TLS.CertFile, s.dep.TLS.KeyFile)
			},
			rate.Run,
		},
		ready: func(context.Context) error { return front.Ready() },
	}, nil
}

// runningScans is records, as identity's recheck reads the scans it checks.
type runningScans struct{ rec *records.Store }

func (r runningScans) RunningInteractive(ctx context.Context) ([]identity.RunningScan, error) {
	rows, err := r.rec.RunningInteractive(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]identity.RunningScan, 0, len(rows))
	for _, sc := range rows {
		x := identity.RunningScan{ID: sc.ID}
		if sc.UserID != nil {
			x.UserID = *sc.UserID
		}
		if sc.GroupID != nil {
			x.GroupID = *sc.GroupID
		}
		out = append(out, x)
	}
	return out, nil
}

// statusClient reads the other pods' /status. It trusts the system roots and tls.ca_file, the cluster issuer's CA,
// and is for nothing else: it does not go through netguard, which always refuses the cluster's ranges.
func statusClient(caFile string) (*http.Client, error) {
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile) //nolint:gosec // the operator's tls.ca_file
		if err != nil {
			return nil, err
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("tls.ca_file holds no certificate")
		}
	}
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			MaxIdleConns:    4, IdleConnTimeout: 30 * time.Second,
		},
		// A redirect would leave the configured URL for one that netguard never checked.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// webRole is the sign-in, the UI API and the single-page application, and web's periodic work.
func webRole(s shared) (role, error) {
	rec := records.New(s.pool)
	qc := queue.NewClient(s.valkey).WithLogger(s.log)
	keys := crypt.New(s.dep.Encryption.KeyFile)
	ids := identity.New(identity.Deps{Pool: s.pool, Valkey: s.valkey, Crypt: keys, Role: config.RoleWeb,
		Config: s.config.Current, Log: s.log, Deployment: s.dep, Scans: runningScans{rec}, Canceller: qc})
	var reads *http.Client
	if s.dep.Web.IngressStatusURL != "" || s.dep.Web.WorkerStatusURL != "" {
		var err error
		if reads, err = statusClient(s.dep.TLS.CAFile); err != nil {
			return role{}, err
		}
	}
	srv := web.New(web.Deps{Identity: ids, Queue: qc, Records: rec, Pool: s.pool, Valkey: s.valkey, Crypt: keys,
		Locations:  storage.New(storage.Deps{Config: s.config.Current}),
		Deployment: s.dep, Config: s.config.Current, StatusHTTP: reads, Log: s.log})
	return role{
		parts: []part{
			func(ctx context.Context) error {
				return srv.Run(ctx, config.Listen, s.dep.TLS.CertFile, s.dep.TLS.KeyFile)
			},
			srv.Subscribe,
			func(ctx context.Context) error { return srv.Work(ctx, s.dep.Admin.PasswordFile, config.OIDCRefresh) },
		},
		ready: func(context.Context) error { return srv.Ready() },
	}, nil
}

// workerRole is the task servers and what they use. configDir holds what clamd-config wrote.
func workerRole(s shared, configDir string) (role, error) {
	values, err := workerValues(configDir)
	if err != nil {
		return role{}, err
	}
	if err := s.config.Pin(values); err != nil {
		return role{}, err
	}
	ceiling, err := engineCeiling(values)
	if err != nil {
		return role{}, err
	}
	st, err := store.New(s.dep)
	if err != nil {
		return role{}, err
	}
	settings := func() config.Settings { return s.config.Current().Settings }

	eng := engine.New(config.ClamdSocket, s.dep.Worker.Slots, ceiling)
	inspector := inspect.NewClient(config.InspectorSocket, config.InspectTimeout)
	lists := blocklist.NewApplier(config.ClamdDBDir, eng, s.log)
	hashes := worker.NewHashSets(config.ClamdDBDir, func() bool { return settings().ScanPUA }, lists)
	signatures := worker.NewSignatures(eng)
	signatures.Loads(hashes.Load, s.log)

	verdicts := cache.New(s.valkey, func() cache.Settings {
		c := s.config.Current().Settings
		return cache.Settings{Enabled: c.CacheEnabled, CleanTTL: time.Duration(c.CacheCleanTTL),
			InfectedTTL: time.Duration(c.CacheInfectedTTL)}
	})
	pipe := pipeline.New(inspector, eng, hashes, worker.Parts{Store: st}, s.dep.Worker.WalkChecks, settings).
		WithRAR(s.dep.Archive.RARCommand)
	guard, err := netguard.New(s.dep)
	if err != nil {
		return role{}, err
	}
	callbacks := identity.New(identity.Deps{Pool: s.pool, Valkey: s.valkey, Crypt: crypt.New(s.dep.Encryption.KeyFile),
		Role: config.RoleWorker, Config: s.config.Current, Log: s.log})
	locations := storage.New(storage.Deps{Config: s.config.Current, CredentialsDir: s.dep.Storage.CredentialsDir,
		Log: s.log})
	w := worker.New(worker.Deps{
		Queue: queue.NewClient(s.valkey).WithLogger(s.log), Store: st, Records: records.New(s.pool), Pipeline: pipe,
		Fetcher: fetch.New(guard), Locations: locations, Notifier: notify.New(guard, callbacks),
		Inspector: inspector, Cache: verdicts, Blocklists: lists, Engine: eng, Signatures: signatures,
		Config: s.config.Current, Log: s.log, Render: renderCallback(settings),
	})
	// A stopping worker waits for its running tasks, which the pod's grace covers.
	tasks := queue.NewServer(s.valkey, w.Handlers(), s.dep.Worker.Slots, config.CallbackConcurrency, config.TaskTimeout,
		s.log)

	s.server.AddStatus("worker", func() any {
		return map[string]any{"slots": s.dep.Worker.Slots, "signatureVersion": signatures.Version().Signature}
	})
	var lifecycle atomic.Pointer[string] // the warning about the working bucket's rules, if any
	s.server.AddStatus("bucketLifecycle", func() any {
		if warning := lifecycle.Load(); warning != nil {
			return map[string]string{"warning": *warning}
		}
		return map[string]string{}
	})

	reads := blocklistReads{pool: s.pool, lists: lists, log: s.log}
	s.config.OnChange(func(old, next *config.Snapshot) {
		if old == nil || old.BlocklistVersion != next.BlocklistVersion {
			go reads.read(context.Background())
		}
	})
	s.server.AddStatus("blocklist", func() any {
		out := map[string]any{"clamd": lists.Loaded()}
		if failure := lists.Failure(); failure != "" {
			out["failure"] = failure
		}
		return out
	})

	parts := []part{
		tasks.Run,
		func(ctx context.Context) error {
			return w.Heartbeat(ctx, s.pod, s.dep.Worker.Slots, tasks.Busy, config.Heartbeat)
		},
		func(ctx context.Context) error {
			queue.RunPeriodic(ctx, queue.NewClient(s.valkey), slices.Collect(maps.Keys(w.Handlers().Periodic)), time.Now, s.log)
			return nil
		},
		func(ctx context.Context) error { reads.first(ctx); return nil },
		lists.Run,
		func(ctx context.Context) error {
			c := settings()
			err := st.CheckLifecycle(ctx, time.Duration(c.ScanMaxWait)+time.Duration(c.ScanTimeout))
			if err == nil {
				obs.BucketLifecycleOK.Set(1)
			} else if ctx.Err() == nil {
				obs.BucketLifecycleOK.Set(0)
				warning := err.Error()
				lifecycle.Store(&warning)
				s.log.Warn("the working bucket's lifecycle rules", "err", err)
			}
			return nil
		},
	}
	if cost := podCostPart(s.log, serviceAccountDir, os.Getenv, tasks.Busy); cost != nil {
		parts = append(parts, cost)
	}

	return role{
		parts: parts,
		rest:  []part{signatures.Run},
		ready: func(ctx context.Context) error {
			ctx, cancel := context.WithTimeout(ctx, probeTimeout)
			defer cancel()
			if err := s.valkey.Ping(ctx).Err(); err != nil {
				return err
			}
			if err := inspector.Ping(ctx); err != nil {
				return err
			}
			// The RAR command's version is in the scan profile: the worker asks for it before it is ready, and waits for
			// an answer only, a version or "unavailable", so a broken command cannot keep it unready.
			pipe.RARVersion(ctx)
			if !lists.Ready() {
				return errors.New("the blocklists are not read yet")
			}
			return signatures.Ready() // clamd's latest answer, and the first hash set
		},
	}, nil
}

// probeEvery is how often the copy worker asks about the volumes.
const probeEvery = time.Minute

// copyRole is the copy worker: placements that touch a volume, and nothing else of a worker's work. It has the volumes
// mounted, and needs neither clamd nor the inspector.
func copyRole(s shared) (role, error) {
	st, err := store.New(s.dep)
	if err != nil {
		return role{}, err
	}
	guard, err := netguard.New(s.dep)
	if err != nil {
		return role{}, err
	}
	callbacks := identity.New(identity.Deps{Pool: s.pool, Valkey: s.valkey, Crypt: crypt.New(s.dep.Encryption.KeyFile),
		Role: config.RoleCopy, Config: s.config.Current, Log: s.log})
	locations := storage.New(storage.Deps{Config: s.config.Current, CredentialsDir: s.dep.Storage.CredentialsDir,
		Log: s.log})
	settings := func() config.Settings { return s.config.Current().Settings }
	w := worker.New(worker.Deps{
		Queue: queue.NewClient(s.valkey).WithLogger(s.log), Store: st, Records: records.New(s.pool),
		Locations: locations, Notifier: notify.New(guard, callbacks), Config: s.config.Current, Log: s.log,
		Render: renderCallback(settings),
	})
	tasks := queue.NewCopyServer(s.valkey, w.Handlers(), s.dep.Worker.Slots, config.TaskTimeout, s.log)
	return role{
		parts: []part{
			tasks.Run,
			func(ctx context.Context) error {
				tick := time.NewTicker(probeEvery)
				defer tick.Stop()
				for {
					worker.ReportLocations(locations.Probe(ctx, true))
					select {
					case <-ctx.Done():
						return nil
					case <-tick.C:
					}
				}
			},
		},
		ready: func(ctx context.Context) error {
			ctx, cancel := context.WithTimeout(ctx, probeTimeout)
			defer cancel()
			return s.valkey.Ping(ctx).Err()
		},
	}, nil
}

// blocklistReads reads the administrators' lists from PostgreSQL and offers them to the applier. One read runs at a
// time, and each reads what is newest.
type blocklistReads struct {
	pool  *pgxpool.Pool
	lists *blocklist.Applier
	log   *slog.Logger
	mu    sync.Mutex
}

// read reads the lists once; a read that fails is logged and the set before stays in use.
func (b *blocklistReads) read(ctx context.Context) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	set, err := db.ReadBlocklist(ctx, b.pool)
	if err != nil {
		if ctx.Err() == nil {
			b.log.Warn("reading the blocklists", "err", err)
		}
		return false
	}
	b.lists.Offer(set)
	return true
}

// first reads the lists, again every few seconds until they have been read once: the worker is not ready before.
func (b *blocklistReads) first(ctx context.Context) {
	for !b.read(ctx) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}
