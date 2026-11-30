// Package config reads, defaults and validates the settings of chitond. The
// settings and the rules checked at start are specified in the low-level
// design page "Configuration"; rule numbers in errors refer to that page.
package config

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Roles of the one program.
const (
	RoleIngress = "ingress"
	RoleWorker  = "worker"
	// RoleUnpacker reads archives that workers hand over and writes their entries to the spool, where any worker scans them.
	// It has no engine and no scratch disk.
	RoleUnpacker = "unpacker"
)

// Policies and modes.
const (
	OnLimitWarn   = "warn"
	OnLimitFail   = "fail"
	OnLimitIgnore = "ignore"

	OnNotOpenedNote = "note"
	OnNotOpenedWarn = "warn"
	OnNotOpenedFail = "fail"

	ModePath   = "path"
	ModeStream = "stream"

	ArchivesOpen = "open"
	ArchivesSkip = "skip"
)

// Lane is a queue lane and its weight for weighted polling.
type Lane struct {
	Name   string
	Weight int
}

// Consumer is a service allowed to send jobs.
type Consumer struct {
	Name   string `json:"name"`
	Secret string `json:"secret"`
	Lane   string `json:"lane,omitempty"`
	// Groups are the dashboard groups the consumer's scans belong to when a job names none: up to 8.
	// `group`, a single name, is read as a one-item list.
	Groups []string `json:"groups,omitempty"`
	Group  string   `json:"group,omitempty"`
	// AllowedGroups are the groups a job may name in its `group` option, each exact or ending in `*`.
	// Without any the option is refused.
	AllowedGroups []string `json:"allowed_groups,omitempty"`
	// AllowedUsers are the users a job may name in its `user` option, each exact, starting with `*`, or `*` alone.
	// Without any the option is refused.
	AllowedUsers []string `json:"allowed_users,omitempty"`
}

// MaxGroups is the most groups a scan, or a consumer's own list, may have.
const MaxGroups = 8

// GroupName and UserName are the forms of a group and of a user label.
var (
	GroupName = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
	UserName  = regexp.MustCompile(`^[A-Za-z0-9._@+:-]{1,254}$`)
)

// AllowsGroup reports whether a job of this consumer may name the group.
func (c Consumer) AllowsGroup(g string) bool {
	for _, a := range c.AllowedGroups {
		if a == g || (strings.HasSuffix(a, "*") && strings.HasPrefix(g, a[:len(a)-1])) {
			return true
		}
	}
	return false
}

// AllowsUser reports whether a job of this consumer may name the user.
func (c Consumer) AllowsUser(u string) bool {
	for _, a := range c.AllowedUsers {
		if a == u || (strings.HasPrefix(a, "*") && strings.HasSuffix(u, a[1:])) {
			return true
		}
	}
	return false
}

// labels checks the consumer's groups and allowances, and folds `group` into Groups.
func (c *Consumer) labels() error {
	if c.Group != "" {
		if len(c.Groups) > 0 {
			return fmt.Errorf("consumer %q has both group and groups", c.Name)
		}
		c.Groups, c.Group = []string{c.Group}, ""
	}
	if len(c.Groups) > MaxGroups {
		return fmt.Errorf("consumer %q has %d groups; the most is %d", c.Name, len(c.Groups), MaxGroups)
	}
	seen := map[string]bool{}
	for _, g := range c.Groups {
		if !GroupName.MatchString(g) {
			return fmt.Errorf("consumer %q: group %q must be 1 to 64 characters from A-Z a-z 0-9 . _ : -", c.Name, g)
		}
		if seen[g] {
			return fmt.Errorf("consumer %q names group %q twice", c.Name, g)
		}
		seen[g] = true
	}
	for _, a := range c.AllowedGroups {
		if p := strings.TrimSuffix(a, "*"); p != "" && !GroupName.MatchString(p) {
			return fmt.Errorf("consumer %q: allowed group %q must be a group name, or one that ends in *", c.Name, a)
		}
	}
	for _, a := range c.AllowedUsers {
		if p := strings.TrimPrefix(a, "*"); p != "" && !UserName.MatchString(p) {
			return fmt.Errorf("consumer %q: allowed user %q must be a user name, or one that starts with *", c.Name, a)
		}
	}
	return nil
}

// Valkey is a connection to a Valkey instance.
type Valkey struct {
	Addr         string
	User         string
	PasswordFile string
	TLS          bool
	CAFile       string
}

// Ingress holds the settings that apply to the ingress role.
type Ingress struct {
	ConsumersFile   string
	Consumers       []Consumer
	MaxBody         int64
	QueueLimit      int
	ConsumerShare   int // percentage, after resolving "auto"
	AdmitTimeout    time.Duration
	RetryAfter      time.Duration
	ReplicaWait     bool
	ReplicaWaitTime time.Duration
	DrainTimeout    time.Duration
	// StopDelay is how long ingress keeps listening, not ready, after it is told to stop,
	// so the Service stops sending it requests before the listener closes.
	StopDelay time.Duration
	MaxExpiry time.Duration
	// ConsumerLimit is the most unfinished jobs one consumer may have.
	ConsumerLimit int
}

// Worker holds the settings that apply to the worker role.
type Worker struct {
	ClamdAddr    string
	ClamdConf    string
	ScanMode     string
	WorkDir      string
	EngineTmpDir string
	// Spool is how to reach the spool, in the implementation's own form; empty turns unpacking off and a worker scans an archive's
	// entries itself. SpoolCredentialsFile holds the credentials for it, and SpoolLimit (an unpacker's) is the most the service
	// may hold in it.
	Spool                string
	SpoolCredentialsFile string
	SpoolLimit           int64
	// ScratchLimit caps the scratch ledger below the volume's size; 0 means the volume's size.
	ScratchLimit int64
	// ScratchFloor is the real free space under which the worker is scratch-low.
	ScratchFloor int64

	Slots          int
	HeavySlots     int
	HeavyThreshold int64
	HeavyDefer     time.Duration
	BundleBytes    int64         // a bundle is closed at this size
	BundleEntries  int           // ... or at this many entries
	BundleTimeout  time.Duration // a bundle job's deadline, from its take
	UnpackGrace    time.Duration // how long a stopping worker lets an unpacker finish its archive
	Lease          time.Duration
	ReapInterval   time.Duration
	MaxAttempts    int
	MaxYields      int
	MaxLost        int // times a worker may be lost while holding a job, because its pod vanished, before the job is set aside
	JobTimeout     time.Duration
	ShutdownGrace  time.Duration
	Block          time.Duration

	MaxFileBytes   int64
	ChunkSize      int64
	ChunkOverlap   int64
	MaxTotalBytes  int64
	StreamChunk    int64
	StreamWholeMax int64
	ParallelChunks int

	OnLimit           string
	OnNotOpened       string
	Archives          string
	ArchiveDepth      int
	ArchiveEntries    int
	ArchiveSize       int64
	ArchiveRatio      int
	ArchiveRatioAfter int64 // the ratio is applied once more than this has expanded
	// DecoderMemory is the most one decompression stream (xz, zstd or bzip2) may use.
	DecoderMemory int64
	// RarCommand is the operator's own RAR tooling, a command line run without a shell in which {file} is the staged archive.
	// Empty: a RAR above the largest file is not opened.
	RarCommand       string
	RarEncryptedExit int
	RarTimeout       time.Duration

	FetchAttempts    int
	FetchTimeout     time.Duration
	CallbackAttempts int
	CallbackTimeout  time.Duration

	Cache Cache

	APITokensFile string
	APIResultTTL  time.Duration
	APISlots      int
	APISyncMax    int64
}

// Cache holds the verdict cache settings. The cache lives in the queue's Valkey, under chiton:cache:.
type Cache struct {
	On            bool
	MemoryCeiling int // percentage of maxmemory in use above which no entry is written
	Timeout       time.Duration
	CleanTTL      time.Duration
	InfectedTTL   time.Duration
	CleanReuse    time.Duration
}

// Enabled reports whether the verdict cache is used.
func (c Cache) Enabled() bool { return c.On }

// Config is the complete configuration of one chitond process.
type Config struct {
	Role         string
	Listen       string
	LogLevel     string
	Valkey       Valkey
	SealKeysFile string
	Lanes        []Lane
	// AllowedHosts, when not empty, limits the host of an artefact and a callback
	// address to these names, each exact or *.suffix. Both roles read it.
	AllowedHosts []string
	DenyNets     []*net.IPNet

	Ingress Ingress // set when Role is ingress
	Worker  Worker  // set when Role is worker
}

// OpenDestinations reports whether no allowed hosts are set, in which case a
// worker can reach any address that is not denied. Both roles log a warning
// at start (event config.open_destinations).
func (c *Config) OpenDestinations() bool {
	return len(c.AllowedHosts) == 0
}

var (
	laneName     = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	consumerName = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
)

var defaultDenyNets = []string{
	"127.0.0.0/8", "::1/128", // loopback
	"169.254.0.0/16", "fe80::/10", // link-local
	"0.0.0.0/8", "::/128", // "this network" and unspecified
	"64:ff9b::/96", // NAT64, which would reach any IPv4 address
}

// loader accumulates the first error while reading settings, so Load reads
// as a list of settings instead of a ladder of error checks.
type loader struct {
	get func(string) string
	err error
}

func (l *loader) fail(key string, err error) {
	if l.err == nil {
		l.err = fmt.Errorf("%s: %w", key, err)
	}
}

func (l *loader) str(key, def string) string {
	if v := l.get(key); v != "" {
		return v
	}
	return def
}

func (l *loader) required(key string) string {
	v := l.get(key)
	if v == "" {
		l.fail(key, fmt.Errorf("rule 1: required setting is missing"))
	}
	return v
}

func (l *loader) integer(key string, def int) int {
	v := l.get(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		l.fail(key, fmt.Errorf("invalid number %q", v))
		return def
	}
	return n
}

func (l *loader) boolean(key string, def bool) bool {
	v := l.get(key)
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		l.fail(key, fmt.Errorf("invalid boolean %q", v))
		return def
	}
	return b
}

func (l *loader) duration(key string, def time.Duration) time.Duration {
	v := l.get(key)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		l.fail(key, fmt.Errorf("invalid duration %q", v))
		return def
	}
	return d
}

func (l *loader) size(key string, def int64) int64 {
	v := l.get(key)
	if v == "" {
		return def
	}
	n, err := ParseSize(v)
	if err != nil {
		l.fail(key, err)
		return def
	}
	return n
}

func (l *loader) list(key string) []string {
	v := l.get(key)
	if v == "" {
		return nil
	}
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// oneOf checks an enumerated setting.
func (l *loader) oneOf(key, def string, allowed ...string) string {
	v := l.str(key, def)
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	l.fail(key, fmt.Errorf("must be one of %s, not %q", strings.Join(allowed, ", "), v))
	return def
}

// file requires that a named file exists and can be read (rule 1).
func (l *loader) file(key, path string) {
	if path == "" {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		l.fail(key, fmt.Errorf("rule 1: file is not readable: %w", err))
		return
	}
	_ = f.Close()
}

func (l *loader) valkey(prefix, defUser string, required bool) Valkey {
	v := Valkey{
		Addr:         l.get(prefix + "_ADDR"),
		User:         l.str(prefix+"_USER", defUser),
		PasswordFile: l.get(prefix + "_PASSWORD_FILE"),
		TLS:          l.boolean(prefix+"_TLS", false),
		CAFile:       l.get(prefix + "_CA_FILE"),
	}
	if required {
		v.Addr = l.required(prefix + "_ADDR")
		v.PasswordFile = l.required(prefix + "_PASSWORD_FILE")
	} else if v.Addr != "" && v.PasswordFile == "" {
		l.fail(prefix+"_PASSWORD_FILE", fmt.Errorf("rule 1: required when %s_ADDR is set", prefix))
	}
	l.file(prefix+"_PASSWORD_FILE", v.PasswordFile)
	l.file(prefix+"_CA_FILE", v.CAFile)
	return v
}

// Load reads the settings through get (os.Getenv in production), applies the
// defaults and checks every rule that needs no look at the host. Rules that
// need the host (12 and 16) are in CheckHost; rule 14 is checked when the
// seal keys are loaded, rule 18 when the queue connects.
func Load(get func(string) string) (*Config, error) {
	l := &loader{get: get}
	c := &Config{
		Role:     l.oneOf("CHITOND_ROLE", "", RoleIngress, RoleWorker, RoleUnpacker),
		Listen:   l.str("CHITOND_LISTEN", ":8080"),
		LogLevel: l.oneOf("CHITOND_LOG_LEVEL", "info", "debug", "info", "warn", "error"),
	}
	c.Valkey = l.valkey("CHITOND_VALKEY", "chitonscan", true)
	c.SealKeysFile = l.required("CHITOND_SEAL_KEYS_FILE")
	l.file("CHITOND_SEAL_KEYS_FILE", c.SealKeysFile)
	c.Lanes = l.lanes(l.str("CHITOND_LANES", "default:1"))
	c.DenyNets = l.denyNets()
	c.AllowedHosts = l.allowedHosts()
	if l.err != nil {
		return nil, l.err
	}
	switch c.Role {
	case RoleIngress:
		c.Ingress = l.ingress(c)
	case RoleWorker:
		c.Worker = l.worker()
	case RoleUnpacker:
		// An unpacker reads the settings of a worker that it uses (fetching, archives, chunks, the verdict cache),
		// and the spool's, and has no engine and no scratch volume: the settings it does not use are read and ignored.
		c.Worker = l.worker()
		c.Worker.SpoolLimit = l.size("CHITOND_SPOOL_LIMIT", 0)
	}
	if l.err != nil {
		return nil, l.err
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func (l *loader) lanes(v string) []Lane {
	var lanes []Lane
	for _, item := range strings.Split(v, ",") {
		item = strings.TrimSpace(item)
		name, w, ok := strings.Cut(item, ":")
		weight, err := strconv.Atoi(w)
		if !ok || err != nil || weight < 1 || weight > 100 || !laneName.MatchString(name) {
			l.fail("CHITOND_LANES", fmt.Errorf("%q is not name:weight with a name of a-z 0-9 - (1 to 32) and a weight of 1 to 100", item))
			return nil
		}
		lanes = append(lanes, Lane{name, weight})
	}
	return lanes
}

func (l *loader) allowedHosts() []string {
	hosts := l.list("CHITOND_ALLOWED_HOSTS")
	for _, h := range hosts {
		if strings.Contains(strings.TrimPrefix(h, "*."), "*") {
			l.fail("CHITOND_ALLOWED_HOSTS", fmt.Errorf("%q: a wildcard is only allowed as the leading *.", h))
			return nil
		}
	}
	return hosts
}

func (l *loader) denyNets() []*net.IPNet {
	items := l.list("CHITOND_DENY_NETS")
	if items == nil {
		items = defaultDenyNets
	}
	var nets []*net.IPNet
	for _, s := range items {
		if !strings.Contains(s, "/") {
			ip := net.ParseIP(s)
			if ip == nil {
				l.fail("CHITOND_DENY_NETS", fmt.Errorf("%q is not an address or a network", s))
				return nil
			}
			bits := 8 * len(ip)
			if ip4 := ip.To4(); ip4 != nil {
				ip, bits = ip4, 32
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			l.fail("CHITOND_DENY_NETS", fmt.Errorf("%q is not an address or a network", s))
			return nil
		}
		nets = append(nets, n)
	}
	return nets
}

func (l *loader) ingress(c *Config) Ingress {
	in := Ingress{
		ConsumersFile:   l.required("CHITOND_CONSUMERS_FILE"),
		MaxBody:         l.size("CHITOND_MAX_BODY", 1<<20),
		QueueLimit:      l.integer("CHITOND_QUEUE_LIMIT", 10000),
		AdmitTimeout:    l.duration("CHITOND_ADMIT_TIMEOUT", 500*time.Millisecond),
		RetryAfter:      l.duration("CHITOND_RETRY_AFTER", 30*time.Second),
		ReplicaWait:     l.boolean("CHITOND_REPLICA_WAIT", false),
		ReplicaWaitTime: l.duration("CHITOND_REPLICA_WAIT_TIMEOUT", 200*time.Millisecond),
		DrainTimeout:    l.duration("CHITOND_DRAIN_TIMEOUT", 10*time.Second),
		StopDelay:       l.duration("CHITOND_STOP_DELAY", 5*time.Second),
		MaxExpiry:       l.duration("CHITOND_MAX_EXPIRY", 24*time.Hour),
	}
	l.file("CHITOND_CONSUMERS_FILE", in.ConsumersFile)
	if l.err != nil {
		return in
	}
	b, err := os.ReadFile(in.ConsumersFile)
	if err == nil {
		err = json.Unmarshal(b, &in.Consumers)
	}
	if err != nil {
		l.fail("CHITOND_CONSUMERS_FILE", fmt.Errorf("not a JSON list of consumers: %w", err))
		return in
	}
	if len(in.Consumers) == 0 {
		l.fail("CHITOND_CONSUMERS_FILE", fmt.Errorf("lists no consumers"))
	}
	for i := range in.Consumers {
		if err := in.Consumers[i].labels(); err != nil {
			l.fail("CHITOND_CONSUMERS_FILE", err)
			return in
		}
	}
	share := l.get("CHITOND_CONSUMER_SHARE")
	n := len(in.Consumers)
	switch {
	case share == "" || share == "auto":
		in.ConsumerShare = autoShare(n)
	default:
		if in.ConsumerShare, err = strconv.Atoi(share); err != nil {
			l.fail("CHITOND_CONSUMER_SHARE", fmt.Errorf("must be auto or a number"))
		}
	}
	in.ConsumerLimit = in.QueueLimit * in.ConsumerShare / 100
	if in.ConsumerLimit < 1 {
		in.ConsumerLimit = 1
	}
	return in
}

// autoShare is the smaller of 40 and 90 / (consumers - 1), at least 1, or 100
// for one consumer.
func autoShare(consumers int) int {
	if consumers <= 1 {
		return 100
	}
	s := 90 / (consumers - 1)
	if s > 40 {
		s = 40
	}
	if s < 1 {
		s = 1
	}
	return s
}

func (l *loader) worker() Worker {
	w := Worker{
		ClamdAddr:            l.str("CHITOND_CLAMD_ADDR", "unix:///run/clamd/clamd.sock"),
		ClamdConf:            l.get("CHITOND_CLAMD_CONF"),
		ScanMode:             l.oneOf("CHITOND_SCAN_MODE", ModePath, ModePath, ModeStream),
		WorkDir:              l.str("CHITOND_WORK_DIR", "/work"),
		EngineTmpDir:         l.get("CHITOND_ENGINE_TMP_DIR"),
		Spool:                l.get("CHITOND_SPOOL"),
		SpoolCredentialsFile: l.get("CHITOND_SPOOL_CREDENTIALS_FILE"),
		ScratchLimit:         l.size("CHITOND_SCRATCH_LIMIT", 0),
		ScratchFloor:         l.size("CHITOND_SCRATCH_FLOOR", 1<<30),

		Slots:          l.integer("CHITOND_SLOTS", 2),
		HeavySlots:     l.integer("CHITOND_HEAVY_SLOTS", 1),
		HeavyThreshold: l.size("CHITOND_HEAVY_THRESHOLD", 1<<30),
		HeavyDefer:     l.duration("CHITOND_HEAVY_DEFER", 30*time.Second),
		BundleBytes:    l.size("CHITOND_BUNDLE_BYTES", 256<<20),
		BundleEntries:  l.integer("CHITOND_BUNDLE_ENTRIES", 2000),
		BundleTimeout:  l.duration("CHITOND_BUNDLE_TIMEOUT", 30*time.Minute),
		UnpackGrace:    l.duration("CHITOND_UNPACK_GRACE", 2*time.Hour),
		Lease:          l.duration("CHITOND_LEASE", 90*time.Second),
		ReapInterval:   l.duration("CHITOND_REAP_INTERVAL", 15*time.Second),
		MaxAttempts:    l.integer("CHITOND_MAX_ATTEMPTS", 3),
		MaxYields:      l.integer("CHITOND_MAX_YIELDS", 10),
		MaxLost:        l.integer("CHITOND_MAX_LOST", 10),
		JobTimeout:     l.duration("CHITOND_JOB_TIMEOUT", 2*time.Hour),
		ShutdownGrace:  l.duration("CHITOND_SHUTDOWN_GRACE", 2*time.Minute),
		Block:          l.duration("CHITOND_BLOCK", 2*time.Second),

		MaxFileBytes:   l.size("CHITOND_MAX_FILE_BYTES", 2047<<20),
		ChunkSize:      l.size("CHITOND_CHUNK_SIZE", 1<<30),
		ChunkOverlap:   l.size("CHITOND_CHUNK_OVERLAP", 16<<20),
		MaxTotalBytes:  l.size("CHITOND_MAX_TOTAL_BYTES", 4<<30),
		StreamChunk:    l.size("CHITOND_STREAM_CHUNK", 128<<20),
		StreamWholeMax: l.size("CHITOND_STREAM_WHOLE_MAX", 512<<20),
		ParallelChunks: l.integer("CHITOND_PARALLEL_CHUNKS", 1),

		OnLimit:           l.oneOf("CHITOND_ON_LIMIT", OnLimitWarn, OnLimitWarn, OnLimitFail, OnLimitIgnore),
		OnNotOpened:       l.oneOf("CHITOND_ON_NOT_OPENED", OnNotOpenedNote, OnNotOpenedNote, OnNotOpenedWarn, OnNotOpenedFail),
		Archives:          l.oneOf("CHITOND_ARCHIVES", ArchivesOpen, ArchivesOpen, ArchivesSkip),
		ArchiveDepth:      l.integer("CHITOND_ARCHIVE_DEPTH", 6),
		ArchiveEntries:    l.integer("CHITOND_ARCHIVE_ENTRIES", 100000),
		ArchiveSize:       l.size("CHITOND_ARCHIVE_SIZE", 32<<30),
		ArchiveRatio:      l.integer("CHITOND_ARCHIVE_RATIO", 1000),
		ArchiveRatioAfter: l.size("CHITOND_ARCHIVE_RATIO_AFTER", 1<<30),
		DecoderMemory:     l.size("CHITOND_DECODER_MEMORY", 256<<20),
		RarCommand:        l.str("CHITOND_RAR_COMMAND", ""),
		RarEncryptedExit:  l.integer("CHITOND_RAR_ENCRYPTED_EXIT", 11),
		RarTimeout:        l.duration("CHITOND_RAR_TIMEOUT", 30*time.Minute),

		FetchAttempts:    l.integer("CHITOND_FETCH_ATTEMPTS", 3),
		FetchTimeout:     l.duration("CHITOND_FETCH_TIMEOUT", 30*time.Second),
		CallbackAttempts: l.integer("CHITOND_CALLBACK_ATTEMPTS", 4),
		CallbackTimeout:  l.duration("CHITOND_CALLBACK_TIMEOUT", 30*time.Second),

		Cache: Cache{
			On:            l.oneOf("CHITOND_CACHE", "on", "on", "off") == "on",
			MemoryCeiling: l.integer("CHITOND_CACHE_MEMORY_CEILING", 60),
			Timeout:       l.duration("CHITOND_CACHE_TIMEOUT", 200*time.Millisecond),
			CleanTTL:      l.duration("CHITOND_CACHE_CLEAN_TTL", 24*time.Hour),
			InfectedTTL:   l.duration("CHITOND_CACHE_INFECTED_TTL", 168*time.Hour),
			CleanReuse:    l.duration("CHITOND_CACHE_CLEAN_REUSE", 6*time.Hour),
		},

		APITokensFile: l.get("CHITOND_API_TOKENS_FILE"),
		APIResultTTL:  l.duration("CHITOND_API_RESULT_TTL", time.Hour),
		APISyncMax:    l.size("CHITOND_API_SYNC_MAX", 256<<20),
	}
	w.APISlots = l.integer("CHITOND_API_SLOTS", 1)
	// The cache may fill only the room the queue is not using: its ceiling stays below the 80% at which ingress refuses jobs.
	if n := w.Cache.MemoryCeiling; n < 1 || n >= 80 {
		l.fail("CHITOND_CACHE_MEMORY_CEILING", fmt.Errorf("must be from 1 to 79, below the 80%% at which ingress refuses jobs, not %d", n))
	}
	l.file("CHITOND_CLAMD_CONF", w.ClamdConf)
	l.file("CHITOND_API_TOKENS_FILE", w.APITokensFile)
	return w
}

// rule is one start-up rule. check returns a message when the rule is broken.
type rule struct {
	n     int
	check func(*Config) string
}

func (c *Config) validate() error {
	var rules []rule
	rules = append(rules, rule{10, checkLanes}, rule{13, checkConsumersDistinct})
	if c.Role == RoleIngress {
		rules = append(rules, rule{17, checkConsumerShare})
	}
	if c.Role == RoleWorker {
		rules = append(rules, workerRules...)
	}
	if c.Role == RoleUnpacker {
		rules = append(rules, unpackerRules...)
	}
	for _, r := range rules {
		if msg := r.check(c); msg != "" {
			return fmt.Errorf("rule %d: %s", r.n, msg)
		}
	}
	return nil
}

func checkLanes(c *Config) string {
	seen := map[string]bool{}
	for _, l := range c.Lanes {
		if seen[l.Name] {
			return fmt.Sprintf("lane %q is repeated in CHITOND_LANES", l.Name)
		}
		seen[l.Name] = true
	}
	// A job with no lane option and no consumer lane goes to "default".
	if !seen["default"] {
		return "CHITOND_LANES must include the lane default"
	}
	for _, cons := range c.Ingress.Consumers {
		if cons.Lane != "" && !seen[cons.Lane] {
			return fmt.Sprintf("consumer %q names lane %q, which is not in CHITOND_LANES", cons.Name, cons.Lane)
		}
	}
	return ""
}

func checkConsumersDistinct(c *Config) string {
	names, secrets := map[string]bool{}, map[string]bool{}
	for _, cons := range c.Ingress.Consumers {
		switch {
		case !consumerName.MatchString(cons.Name):
			return fmt.Sprintf("consumer name %q must be 1 to 32 characters from a-z 0-9 -", cons.Name)
		case len(cons.Secret) < 32:
			return fmt.Sprintf("the secret of consumer %q is shorter than 32 characters", cons.Name)
		case names[cons.Name]:
			return fmt.Sprintf("consumer name %q is used twice", cons.Name)
		case secrets[cons.Secret]:
			return fmt.Sprintf("consumer %q has the same secret as another consumer", cons.Name)
		}
		names[cons.Name], secrets[cons.Secret] = true, true
	}
	return ""
}

func checkConsumerShare(c *Config) string {
	in := c.Ingress
	if in.QueueLimit < 1 {
		return "CHITOND_QUEUE_LIMIT must be at least 1"
	}
	if in.ConsumerShare < 1 || in.ConsumerShare > 100 {
		return "CHITOND_CONSUMER_SHARE must be 1 to 100"
	}
	// With more than 91 consumers the rule cannot be met and is not applied.
	if n := len(in.Consumers); n <= 91 && (n-1)*in.ConsumerShare > 90 {
		return fmt.Sprintf("with %d consumers a share of %d%% leaves less than a tenth of the queue limit for one consumer; lower CHITOND_CONSUMER_SHARE to at most %d", n, in.ConsumerShare, 90/(n-1))
	}
	return ""
}
