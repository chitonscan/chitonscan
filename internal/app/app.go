// Package app starts a chitond process in its role. It is the only place that
// knows every module: it reads the configuration, connects to Valkey, builds
// the pieces and runs them until the context ends.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/chitonscan/chitonscan/internal/cache"
	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/console"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/fetch"
	"github.com/chitonscan/chitonscan/internal/frontdoor"
	"github.com/chitonscan/chitonscan/internal/notify"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/seal"
	"github.com/chitonscan/chitonscan/internal/spool"
	"github.com/chitonscan/chitonscan/internal/worker"
	"github.com/redis/go-redis/v9"
)

// Version is set at build time with -ldflags "-X .../internal/app.Version=...".
var Version = "dev"

// EngineWait is how long a worker waits for its scan engine at start before it
// exits, so the pod restarts.
const EngineWait = 5 * time.Minute

// Options are the seams a test uses. The zero value is production.
type Options struct {
	// Stdout is where log lines go. Nil means os.Stdout.
	Stdout io.Writer
	// Listening is called with the address the HTTP listener bound, once it is open.
	Listening func(net.Addr)
	// Dial connects to a Valkey. Nil means queue.Dial.
	Dial func(config.Valkey) (*redis.Client, error)
	// DialCache connects to the verdict cache's Valkey. Nil means cache.Dial.
	DialCache func(config.Valkey, time.Duration) (*redis.Client, error)
	// EngineWait overrides EngineWait.
	EngineWait time.Duration
	// Spool replaces the spool that CHITOND_SPOOL names, which a test supplies in memory: it is asked for a store that may write (an
	// unpacker's) or only read (a worker's).
	Spool func(writer bool) spool.Store
	// Identity replaces the identity provider of the console, which is otherwise discovered from its issuer address.
	Identity console.Identity
}

// Run reads the settings through getenv, starts the process in its role and
// returns when ctx ends and the stop sequence is done. An error means the
// process could not start, or failed; the caller exits with status 1. A
// broken start-up rule is such an error and names the rule.
func Run(ctx context.Context, getenv func(string) string, o Options) error {
	if o.Stdout == nil {
		o.Stdout = os.Stdout
	}
	if o.Dial == nil {
		o.Dial = queue.Dial
	}
	if o.EngineWait == 0 {
		o.EngineWait = EngineWait
	}
	// Logging comes before the configuration, so a refusal to start is logged.
	role := getenv("CHITOND_ROLE")
	if role != config.RoleIngress && role != config.RoleWorker && role != config.RoleUnpacker && role != config.RoleConsole {
		role = "process"
	}
	level := slog.LevelInfo
	if l, ok := obs.ParseLevel(getenv("CHITOND_LOG_LEVEL")); ok {
		level = l
	}
	log := obs.NewLogger(o.Stdout, level, role)

	cfg, err := config.Load(getenv)
	if err != nil {
		obs.Event(ctx, log, slog.LevelError, "config.invalid", "err", err.Error())
		return err
	}
	log = obs.NewLogger(o.Stdout, level, cfg.Role)
	if cfg.Role == config.RoleConsole {
		return runConsole(ctx, cfg, log, o)
	}
	if cfg.OpenDestinations() {
		obs.Event(ctx, log, slog.LevelWarn, obs.EventOpenDestinations)
	}
	keys, err := seal.LoadKeys(cfg.SealKeysFile)
	if err != nil {
		obs.Event(ctx, log, slog.LevelError, "config.invalid", "err", err.Error())
		return err
	}
	sealer, err := seal.New(keys)
	if err != nil {
		return err
	}
	if cfg.Role == config.RoleWorker {
		limit, err := cfg.CheckHost(config.OSHost{})
		if err != nil {
			obs.Event(ctx, log, slog.LevelError, "config.invalid", "err", err.Error())
			return err
		}
		config.ApplyMemoryLimit(limit)
	}

	rdb, err := o.Dial(cfg.Valkey)
	if err != nil {
		return err
	}
	defer rdb.Close()
	var lanes []string
	weights := map[string]int{}
	for _, l := range cfg.Lanes {
		lanes = append(lanes, l.Name)
		weights[l.Name] = l.Weight
	}
	qopt := queue.Options{Lanes: lanes, Weights: weights, Lease: cfg.Worker.Lease, ReapInterval: cfg.Worker.ReapInterval, MaxAttempts: cfg.Worker.MaxAttempts, MaxYields: cfg.Worker.MaxYields, MaxLost: cfg.Worker.MaxLost}
	if cfg.Role == config.RoleIngress { // ingress needs only the scripts it calls; the worker's settings do not apply
		qopt.Lease, qopt.ReapInterval, qopt.MaxAttempts, qopt.MaxYields = time.Minute, time.Second, 1, 1
	}
	qctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	q, unbounded, err := queue.New(qctx, rdb, qopt)
	cancel()
	if err != nil {
		obs.Event(ctx, log, slog.LevelError, "config.invalid", "err", err.Error())
		return err
	}
	if unbounded {
		obs.Event(ctx, log, slog.LevelWarn, obs.EventValkeyUnbounded)
	}

	var consumers []string
	for _, c := range cfg.Ingress.Consumers {
		consumers = append(consumers, c.Name)
	}
	metrics := obs.New(obs.Options{Role: cfg.Role, Version: Version, Consumers: consumers, Lanes: lanes, Cache: cfg.Worker.Cache.Enabled()})
	health := obs.NewHealth(cfg.Role, Version, metrics.Registry)
	mux := http.NewServeMux()
	health.Register(mux)

	var (
		runRole func(ctx context.Context)
		onStop  func()
		drain   = 5 * time.Second
		delay   time.Duration
		roleErr = make(chan error, 1)
	)
	switch cfg.Role {
	case config.RoleIngress:
		front := frontdoor.New(frontdoor.Deps{Cfg: cfg, Queue: q, Sealer: sealer, Metrics: metrics, Log: log})
		front.Register(mux, health)
		runRole = front.Run
		onStop = front.Stop
		drain = cfg.Ingress.DrainTimeout
		delay = cfg.Ingress.StopDelay
	case config.RoleWorker, config.RoleUnpacker:
		unpacker := cfg.Role == config.RoleUnpacker
		var eng engine.Engine
		if !unpacker {
			e, err := engine.NewClamd(cfg.Worker.ClamdAddr)
			if err != nil {
				return err
			}
			eng = e
		}
		vc, err := verdictCache(cfg.Worker.Cache, metrics, log, o.DialCache)
		if err != nil {
			return err
		}
		store, err := openSpool(cfg.Worker, unpacker, o)
		if err != nil {
			obs.Event(ctx, log, slog.LevelError, "config.invalid", "err", err.Error())
			return err
		}
		pl := &pipeline.Pipeline{
			Cfg: cfg.Worker, Engine: eng, Metrics: metrics, Log: log, Cache: vc,
			Fetcher: fetch.NewHTTP(cfg.DenyNets, cfg.Worker.FetchTimeout).Allow(cfg.AllowedHosts),
		}
		var runner worker.Runner = pl
		if unpacker {
			pl.Spool, pl.UQ = store, q
			runner = pipeline.UnpackRunner{Pipeline: pl}
		}
		if cfg.Worker.Waivers {
			pl.Waivers = q // read-only on the exceptions: the workers' account can look one up and never make one
		}
		deps := worker.Deps{
			Cfg: cfg.Worker, ID: worker.NewID(podName()), Version: Version, Queue: q, Runner: runner, Engine: eng, Sealer: sealer,
			Notifier: notify.NewHTTP(cfg.DenyNets, cfg.Worker.CallbackAttempts, cfg.Worker.CallbackTimeout).Allow(cfg.AllowedHosts),
			Metrics:  metrics, Log: log, Volume: config.OSHost{}, Cache: vc, Unpacker: unpacker,
		}
		if store != nil {
			deps.Spool = store
		}
		if unpacker {
			deps.UnpackQueue = q
		}
		w := worker.New(deps)
		w.Register(health)
		if !unpacker && cfg.Worker.APITokensFile != "" {
			if err := w.LoadAPI(cfg.Worker.APITokensFile); err != nil {
				obs.Event(ctx, log, slog.LevelError, "config.invalid", "err", err.Error())
				return err
			}
			w.RegisterAPI(mux)
		}
		// The listener is up while the engine is awaited, so the pod's probes see a
		// process that is alive but not ready.
		runRole = func(ctx context.Context) {
			if err := w.Start(ctx, o.EngineWait); err != nil {
				if ctx.Err() == nil {
					obs.Event(ctx, log, slog.LevelError, obs.EventEngineDown, "err", err.Error())
					roleErr <- err
				}
				return
			}
			w.Run(ctx)
		}
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	if o.Listening != nil {
		o.Listening(ln.Addr())
	}
	obs.Event(ctx, log, slog.LevelInfo, obs.EventProcessStarted, "version", Version, "listen", ln.Addr().String())

	roleDone := make(chan struct{})
	rctx, rcancel := context.WithCancel(ctx)
	defer rcancel()
	go func() { runRole(rctx); close(roleDone) }()

	select {
	case <-ctx.Done():
	case err := <-roleErr: // a worker whose engine never answered
		_ = srv.Close()
		return err
	case err := <-serveErr:
		rcancel()
		<-roleDone
		return fmt.Errorf("serve: %w", err)
	}
	// Stop: report not ready first so the Service sends no new requests, finish what is
	// running (a worker's own grace period is inside runRole), then close the listener.
	if onStop != nil {
		onStop()
		// The Service takes a few seconds to stop sending requests: keep answering meanwhile.
		time.Sleep(delay)
	}
	<-roleDone
	sctx, scancel := context.WithTimeout(context.Background(), drain)
	defer scancel()
	if err := srv.Shutdown(sctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return nil
}

// podName is the pod's name, which Kubernetes sets as the host name.
func podName() string {
	if h := strings.TrimSpace(os.Getenv("HOSTNAME")); h != "" {
		return h
	}
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "chitond"
	}
	return h
}

// verdictCache connects the verdict cache, or returns nil when none is configured. It does
// not check that the cache answers: a cache that is down is a miss, never a failure.
// quietRedis stops the Redis client printing its own unstructured lines: everything the process
// says is a JSON log event, and the failures are counted and logged by the callers.
type quietRedis struct{}

func (quietRedis) Printf(context.Context, string, ...interface{}) {}

// It is global, so it also silences the queue client's diagnostics: a queue problem still shows as the
// counted error, the valkey.down event and /status, which is what an operator reads.
func init() { redis.SetLogger(quietRedis{}) }

func verdictCache(c config.Cache, m *obs.Metrics, log *slog.Logger, dial func(config.Valkey, time.Duration) (*redis.Client, error)) (cache.Cache, error) {
	if !c.Enabled() {
		return nil, nil
	}
	if dial == nil {
		dial = cache.Dial
	}
	rdb, err := dial(c.Valkey, c.Timeout)
	if err != nil {
		return nil, fmt.Errorf("verdict cache: %w", err)
	}
	return cache.New(rdb, cache.Options{
		Timeout: c.Timeout,
		Hooks: cache.Hooks{
			Error: func(op string, _ error) { m.CacheErrors.WithLabelValues(op).Inc() },
			State: func(up bool, err error) {
				if up {
					m.CacheUp.Set(1)
					obs.Event(context.Background(), log, slog.LevelInfo, obs.EventCacheUp)
					return
				}
				m.CacheUp.Set(0)
				obs.Event(context.Background(), log, slog.LevelWarn, obs.EventCacheDown, "err", err.Error())
			},
		},
	}), nil
}

// runConsole runs the approval console (FR-30). It has no queue, no engine and no credentials to open: its own Valkey
// account, an identity provider to sign people in with, and a key that signs the cookies.
func runConsole(ctx context.Context, cfg *config.Config, log *slog.Logger, o Options) error {
	fail := func(err error) error {
		obs.Event(ctx, log, slog.LevelError, "config.invalid", "err", err.Error())
		return err
	}
	key, err := os.ReadFile(cfg.Console.SessionKeyFile)
	if err != nil {
		return fail(err)
	}
	rdb, err := o.Dial(cfg.Valkey)
	if err != nil {
		return err
	}
	defer rdb.Close()
	store := console.NewValkeyStore(rdb)
	pctx, pcancel := context.WithTimeout(ctx, 10*time.Second)
	err = store.Ping(pctx)
	pcancel()
	if err != nil {
		return fail(fmt.Errorf("valkey: %w", err))
	}
	id := o.Identity
	if id == nil {
		dctx, dcancel := context.WithTimeout(ctx, 30*time.Second)
		id, err = console.NewOIDC(dctx, cfg.Console)
		dcancel()
		if err != nil {
			return fail(err)
		}
	}
	srv, err := console.New(console.Deps{Cfg: cfg.Console, Store: store, Identity: id, SessionKey: []byte(strings.TrimRight(string(key), "\r\n")), Log: log})
	if err != nil {
		return fail(err)
	}
	metrics := obs.New(obs.Options{Role: cfg.Role, Version: Version})
	health := obs.NewHealth(cfg.Role, Version, metrics.Registry)
	mux := http.NewServeMux()
	health.Register(mux)
	srv.Register(mux, health)

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	hs := &http.Server{Handler: srv.Handler(mux), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	serveErr := make(chan error, 1)
	go func() { serveErr <- hs.Serve(ln) }()
	if o.Listening != nil {
		o.Listening(ln.Addr())
	}
	obs.Event(ctx, log, slog.LevelInfo, obs.EventProcessStarted, "version", Version, "listen", ln.Addr().String())
	rctx, rcancel := context.WithCancel(ctx)
	defer rcancel()
	go srv.Run(rctx)
	select {
	case <-ctx.Done():
	case err := <-serveErr:
		return fmt.Errorf("serve: %w", err)
	}
	// Stop: not ready, then finish the requests in progress for up to 10 seconds. A grant is one transaction, so it
	// either happened or did not.
	srv.Stop()
	sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer scancel()
	if err := hs.Shutdown(sctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return nil
}

// openSpool opens the spool that the settings name, for reading (a worker) or for writing too (an unpacker). Without one it returns nil.
func openSpool(w config.Worker, writer bool, o Options) (spool.Store, error) {
	if w.Spool == "" {
		return nil, nil
	}
	if o.Spool != nil {
		return o.Spool(writer), nil
	}
	c, err := spool.ParseS3(w.Spool)
	if err != nil {
		return nil, err
	}
	creds, err := spool.ReadCredentials(w.SpoolCredentialsFile)
	if err != nil {
		return nil, err
	}
	return spool.OpenS3(c, creds)
}
