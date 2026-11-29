package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/cache"
	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// memCache is a verdict cache in memory.
type memCache struct {
	mu   sync.Mutex
	m    map[string]cache.Entry
	gets []string
	down bool
}

func newMemCache() *memCache { return &memCache{m: map[string]cache.Entry{}} }

func (c *memCache) Get(_ context.Context, scope, sha, profile string) (cache.Entry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := cache.Key(scope, sha, profile)
	c.gets = append(c.gets, k)
	if c.down {
		return cache.Entry{}, false
	}
	e, ok := c.m[k]
	return e, ok
}

func (c *memCache) Put(_ context.Context, scope, sha, profile string, e cache.Entry, _ time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[cache.Key(scope, sha, profile)] = e
}

func (c *memCache) Up() bool { return !c.down }

// counting counts the scans that reach the engine.
type counting struct {
	engine.Engine
	scans atomic.Int32
}

func (c *counting) ScanPath(ctx context.Context, p string) (engine.Reply, error) {
	c.scans.Add(1)
	return c.Engine.ScanPath(ctx, p)
}

func (c *counting) ScanStream(ctx context.Context, r io.Reader) (engine.Reply, error) {
	c.scans.Add(1)
	return c.Engine.ScanStream(ctx, r)
}

func hash(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

type cacheFixture struct {
	*fixture
	c    *memCache
	eng  *counting
	data []byte
}

// newCacheFixture serves data at /x and gives the pipeline a cache and a clean reuse age of 6 hours.
func newCacheFixture(t *testing.T, data []byte, mod func(*config.Worker)) *cacheFixture {
	t.Helper()
	f := newFixture(t, func(c *config.Worker) {
		c.Cache.CleanReuse = 6 * time.Hour
		if mod != nil {
			mod(c)
		}
	})
	cf := &cacheFixture{fixture: f, c: newMemCache(), data: data, eng: &counting{Engine: f.p.Engine}}
	f.p.Engine = cf.eng
	f.p.Cache = cf.c
	f.serve("/x", data)
	return cf
}

func (cf *cacheFixture) job(mod func(*Job)) Result {
	cf.t.Helper()
	j := Job{Key: "k1", ArtefactURL: cf.srv.URL + "/x?token=secret-token", Name: "lodash", Version: "4.17.20", Scope: "c1"}
	if mod != nil {
		mod(&j)
	}
	return cf.runJob(j)
}

func (cf *cacheFixture) put(scope, profile string, e cache.Entry) {
	cf.c.Put(context.Background(), scope, hash(cf.data), profile, e, time.Hour)
}

func (cf *cacheFixture) lookups(result string) float64 {
	return testutil.ToFloat64(cf.p.Metrics.CacheLookups.WithLabelValues(result))
}

// FR-24: an infected verdict is reused while it exists, and the scan is skipped.
func TestCacheInfectedHitSkipsTheScan(t *testing.T) {
	cf := newCacheFixture(t, []byte("hello"), nil)
	cf.put("c1", cache.ProfileOpen, cache.Entry{Outcome: cache.Infected, Sig: "Win.Test.Stored", SigVer: sigVersion - 5, At: time.Now().Add(-30 * 24 * time.Hour).Unix()})
	res := cf.job(nil)
	cf.want(res, Infected, `{"format":"entrepot","findings":[{"vulnId":"Win.Test.Stored","severity":"critical","package":"lodash","installedVersion":"4.17.20","title":"Malware detected: Win.Test.Stored"}],"scannerVersion":"`+scanner+`"}`)
	if cf.eng.scans.Load() != 0 || !res.CacheHit || res.Mode != ModeCached || res.Verdict != nil || res.Signature != "Win.Test.Stored" {
		t.Fatalf("scans %d, %+v", cf.eng.scans.Load(), res)
	}
	if cf.lookups("hit") != 1 {
		t.Fatalf("hits = %v", cf.lookups("hit"))
	}
}

// FR-24: a clean verdict is reused on the same signature set, whatever its age, and within the
// reuse age on another; beyond it the artefact is scanned again, and 0 means the same set only.
func TestCacheCleanReuse(t *testing.T) {
	now := func(ago time.Duration) int64 { return time.Unix(1_700_000_000, 0).Add(-ago).Unix() }
	for _, tc := range []struct {
		name   string
		reuse  time.Duration
		sigver int64
		age    time.Duration
		hit    bool
	}{
		{"same set, very old", 6 * time.Hour, 0, 90 * 24 * time.Hour, sigVersion != 0},
		{"older set, young", 6 * time.Hour, -1, time.Hour, true},
		{"older set, past the reuse age", 6 * time.Hour, -1, 7 * time.Hour, false},
		{"older set, reuse age 0", 0, -1, time.Second, false},
		{"same set, reuse age 0", 0, 0, 24 * time.Hour, sigVersion != 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cf := newCacheFixture(t, []byte("hello"), func(c *config.Worker) { c.Cache.CleanReuse = tc.reuse })
			cf.put("c1", cache.ProfileOpen, cache.Entry{Outcome: cache.Clean, SigVer: sigVersion + tc.sigver, At: now(tc.age)})
			res := cf.job(nil)
			if res.Outcome != Clean {
				t.Fatalf("%+v", res)
			}
			if tc.hit != (cf.eng.scans.Load() == 0) || tc.hit != res.CacheHit {
				t.Fatalf("hit = %v: %d scans, %+v", tc.hit, cf.eng.scans.Load(), res)
			}
			if !tc.hit && cf.lookups("stale") != 1 {
				t.Fatalf("stale = %v", cf.lookups("stale"))
			}
		})
	}
}

// T15, FR-24: a verdict is only for the consumer that earned it, and only for the same profile.
func TestCacheScopeAndProfile(t *testing.T) {
	cf := newCacheFixture(t, []byte("hello"), nil)
	cf.put("c1", cache.ProfileSkip, cache.Entry{Outcome: cache.Infected, Sig: "Win.Test.Stored", At: time.Now().Unix()})
	// Another consumer: a miss.
	if res := cf.job(func(j *Job) { j.Scope = "c2"; j.Options.Archives = config.ArchivesSkip }); res.CacheHit || cf.eng.scans.Load() != 1 {
		t.Fatalf("another consumer was served: %+v", res)
	}
	// The same consumer with archives opened: a miss, so a shallow verdict never stands for a deep scan.
	if res := cf.job(func(j *Job) { j.Options.Archives = config.ArchivesOpen }); res.CacheHit || cf.eng.scans.Load() != 2 {
		t.Fatalf("a skip verdict was used for an open job: %+v", res)
	}
	// The same consumer and profile: a hit.
	if res := cf.job(func(j *Job) { j.Options.Archives = config.ArchivesSkip }); !res.CacheHit || cf.eng.scans.Load() != 2 {
		t.Fatalf("no hit: %+v", res)
	}
	// With no option the operator's setting decides the profile.
	cf2 := newCacheFixture(t, []byte("hello"), func(c *config.Worker) { c.Archives = config.ArchivesSkip })
	cf2.put("c1", cache.ProfileSkip, cache.Entry{Outcome: cache.Infected, Sig: "Win.Test.Stored", At: time.Now().Unix()})
	if res := cf2.job(nil); !res.CacheHit {
		t.Fatalf("the operator's archives setting was not used for the profile: %+v", res)
	}
}

// A scan stores nothing itself: the pipeline hands the worker the verdict and its key.
func TestCacheScanReturnsAVerdictToStore(t *testing.T) {
	cf := newCacheFixture(t, []byte("hello"), nil)
	res := cf.job(nil)
	v := res.Verdict
	if v == nil || v.Scope != "c1" || v.Profile != cache.ProfileOpen || v.SHA256 != hash(cf.data) || v.Outcome != Clean {
		t.Fatalf("verdict %+v", v)
	}
	if len(cf.c.m) != 0 {
		t.Fatal("the pipeline wrote to the cache itself")
	}
	// A miss was counted.
	if cf.lookups("miss") != 1 {
		t.Fatalf("misses = %v", cf.lookups("miss"))
	}
}

// FR-24, FR-7: a hit gives the same body as the scan did: plainly clean for chunked content, and the same not-opened
// finding for a RAR above the engine's largest file.
func TestCacheHitRebuildsContentNotOpened(t *testing.T) {
	for name, data := range map[string][]byte{
		"chunked": big(3*mib, "", 0),
		"rar":     append([]byte("Rar!\x1a\x07"), big(3*mib, "", 0)...),
	} {
		t.Run(name, func(t *testing.T) {
			cf := newCacheFixture(t, data, func(c *config.Worker) { c.OnNotOpened = config.OnNotOpenedWarn })
			scanned := cf.job(nil)
			if scanned.Outcome != Clean || scanned.CacheHit || scanned.Verdict == nil {
				t.Fatalf("%+v", scanned)
			}
			if has := strings.Contains(scanned.Body, "ChitonScan.ContentNotOpened"); has != (name != "chunked") {
				t.Fatalf("the not-opened finding is present = %v for %s: %s", has, name, scanned.Body)
			}
			cf.put("c1", cache.ProfileOpen, cache.Entry{Outcome: cache.Clean, SigVer: scanned.Verdict.SigVersion, At: cf.clk.now().Unix()})
			scans := cf.eng.scans.Load()
			hit := cf.job(nil)
			if !hit.CacheHit || cf.eng.scans.Load() != scans {
				t.Fatalf("no hit: %+v", hit)
			}
			if hit.Body != scanned.Body {
				t.Fatalf("the finding differs\nscan: %s\nhit:  %s", scanned.Body, hit.Body)
			}
		})
	}
}

// The lookup uses the digest of the bytes downloaded. A server that states another file's digest
// is refused before the cache is asked, so it cannot be given another file's verdict.
func TestCacheLookupUsesTheDownloadedBytes(t *testing.T) {
	cf := newCacheFixture(t, []byte("the file whose verdict is stored"), nil)
	cf.put("c1", cache.ProfileOpen, cache.Entry{Outcome: cache.Clean, SigVer: sigVersion, At: cf.clk.now().Unix()})
	other := []byte("a different file")
	cf.mux.HandleFunc("/y", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Checksum-Sha256", hash(cf.data)) // claims to be the stored file
		_, _ = w.Write(other)
	})
	res := cf.job(func(j *Job) { j.ArtefactURL = cf.srv.URL + "/y" })
	cf.want(res, Failed, `{"error":"checksum mismatch"}`)
	if len(cf.c.gets) != 0 {
		t.Fatalf("the cache was asked: %v", cf.c.gets)
	}
	// Without the header the lookup is for the bytes received.
	cf.mux.HandleFunc("/z", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(other) })
	cf.job(func(j *Job) { j.ArtefactURL = cf.srv.URL + "/z" })
	if len(cf.c.gets) != 1 || cf.c.gets[0] != cache.Key("c1", hash(other), cache.ProfileOpen) {
		t.Fatalf("lookups: %v", cf.c.gets)
	}
}

// A cache that is down is a miss: the job is scanned as usual.
func TestCacheDownIsAMiss(t *testing.T) {
	cf := newCacheFixture(t, []byte("hello"), nil)
	cf.put("c1", cache.ProfileOpen, cache.Entry{Outcome: cache.Infected, Sig: "Win.Test.Stored", At: time.Now().Unix()})
	cf.c.down = true
	res := cf.job(nil)
	if res.Outcome != Clean || res.CacheHit || cf.eng.scans.Load() != 1 {
		t.Fatalf("%+v, %d scans", res, cf.eng.scans.Load())
	}
}

// A job with no scope, or a pipeline with no cache, never touches the cache.
func TestCacheOffForAJobWithoutScope(t *testing.T) {
	cf := newCacheFixture(t, []byte("hello"), nil)
	cf.job(func(j *Job) { j.Scope = "" })
	if len(cf.c.gets) != 0 {
		t.Fatalf("lookups: %v", cf.c.gets)
	}
	cf.p.Cache = nil
	if res := cf.job(nil); res.Outcome != Clean || res.Verdict == nil {
		t.Fatalf("%+v", res)
	}
}

// A signature version of 0 means "not known": two of them are not the same set, so only the age decides.
func TestCacheVersionZeroIsUnknown(t *testing.T) {
	cf := newCacheFixture(t, []byte("hello"), nil)
	cf.p.Engine = &counting{Engine: zeroVersion{cf.eng.Engine}}
	cf.put("c1", cache.ProfileOpen, cache.Entry{Outcome: cache.Clean, SigVer: 0, At: cf.clk.now().Add(-48 * time.Hour).Unix()})
	if res := cf.job(nil); res.CacheHit {
		t.Fatalf("a clean verdict of an unknown signature set, 48 hours old, was reused: %+v", res)
	}
	cf.put("c1", cache.ProfileOpen, cache.Entry{Outcome: cache.Clean, SigVer: 0, At: cf.clk.now().Add(-time.Hour).Unix()})
	if res := cf.job(nil); !res.CacheHit {
		t.Fatalf("a young one was not reused: %+v", res)
	}
}

// zeroVersion is an engine that reports signature version 0.
type zeroVersion struct{ engine.Engine }

func (z zeroVersion) Version(ctx context.Context) (engine.Version, error) {
	v, err := z.Engine.Version(ctx)
	v.Signature = 0
	return v, err
}
