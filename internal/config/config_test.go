package config

import (
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

type fixture struct {
	t   *testing.T
	env map[string]string
	dir string
}

func newFixture(t *testing.T, role string) *fixture {
	t.Helper()
	dir := t.TempDir()
	f := &fixture{t: t, dir: dir, env: map[string]string{}}
	f.env["CHITOND_ROLE"] = role
	f.env["CHITOND_VALKEY_ADDR"] = "valkey:6379"
	f.env["CHITOND_VALKEY_PASSWORD_FILE"] = f.write("pw", "pw\n")
	f.env["CHITOND_SEAL_KEYS_FILE"] = f.write("keys", "1:"+base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if role == RoleIngress {
		f.consumers(`[{"name":"entrepot","secret":"` + strings.Repeat("a", 32) + `"}]`)
	}
	return f
}

func (f *fixture) write(name, content string) string {
	p := filepath.Join(f.dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *fixture) consumers(js string) { f.env["CHITOND_CONSUMERS_FILE"] = f.write("consumers", js) }

func (f *fixture) load() (*Config, error) {
	return Load(func(k string) string { return f.env[k] })
}

func (f *fixture) mustFail(want string) {
	f.t.Helper()
	_, err := f.load()
	if err == nil || !strings.Contains(err.Error(), want) {
		f.t.Fatalf("err = %v, want it to contain %q", err, want)
	}
}

// NFR-10: safe defaults, documented in the configuration page.
func TestWorkerDefaults(t *testing.T) {
	c, err := newFixture(t, RoleWorker).load()
	if err != nil {
		t.Fatal(err)
	}
	w := c.Worker
	if c.Listen != ":8080" || c.LogLevel != "info" || c.Valkey.User != "chitonscan" {
		t.Errorf("common defaults: %+v", c)
	}
	if w.MaxFileBytes != 2047<<20 || w.ChunkSize != 1<<30 || w.ChunkOverlap != 16<<20 || w.MaxTotalBytes != 4<<30 ||
		w.StreamChunk != 128<<20 || w.StreamWholeMax != 512<<20 {
		t.Errorf("size defaults: %+v", w)
	}
	if w.Slots != 2 || w.HeavySlots != 1 || w.Lease != 90*time.Second || w.JobTimeout != 2*time.Hour ||
		w.ShutdownGrace != 2*time.Minute || w.ReapInterval != 15*time.Second || w.MaxAttempts != 3 || w.MaxYields != 10 {
		t.Errorf("timing defaults: %+v", w)
	}
	if w.Spool != "" || w.SpoolCredentialsFile != "" || w.BundleBytes != 256<<20 || w.BundleEntries != 2000 || w.ScratchLimit != 0 || w.ScratchFloor != 1<<30 ||
		w.BundleTimeout != 30*time.Minute || w.UnpackGrace != 2*time.Hour {
		t.Errorf("unpack defaults: %+v", w)
	}
	if w.OnLimit != OnLimitWarn || w.OnNotOpened != OnNotOpenedNote || w.Archives != ArchivesOpen || w.ScanMode != ModePath {
		t.Errorf("policy defaults: %+v", w)
	}
	if w.Cache.Enabled() || w.Cache.User != "chitonscan-cache" || w.APISlots != 1 || w.APITokensFile != "" {
		t.Errorf("cache and api defaults: %+v", w.Cache)
	}
	if len(c.Lanes) != 1 || c.Lanes[0] != (Lane{"default", 1}) {
		t.Errorf("lanes = %v", c.Lanes)
	}
}

func TestIngressDefaults(t *testing.T) {
	c, err := newFixture(t, RoleIngress).load()
	if err != nil {
		t.Fatal(err)
	}
	in := c.Ingress
	if in.MaxBody != 1<<20 || in.QueueLimit != 10000 || in.AdmitTimeout != 500*time.Millisecond || in.RetryAfter != 30*time.Second ||
		in.MaxExpiry != 24*time.Hour || in.DrainTimeout != 10*time.Second || in.ReplicaWait {
		t.Errorf("defaults: %+v", in)
	}
	if in.ConsumerShare != 100 || in.ConsumerLimit != 10000 {
		t.Errorf("one consumer: share %d limit %d", in.ConsumerShare, in.ConsumerLimit)
	}
	if !c.OpenDestinations() {
		t.Error("no allowed hosts must report open destinations")
	}
	// Loopback, link-local and unspecified are denied; a private range is not.
	if !denied(c, "127.0.0.1") || !denied(c, "169.254.169.254") || !denied(c, "::1") || !denied(c, "0.0.0.0") || !denied(c, "0.1.2.3") || !denied(c, "64:ff9b::a00:1") || denied(c, "10.0.0.1") {
		t.Error("default deny networks")
	}
}

func denied(c *Config, ip string) bool {
	for _, n := range c.DenyNets {
		if n.Contains(parse(ip)) {
			return true
		}
	}
	return false
}

func TestRequiredSettings(t *testing.T) {
	for _, key := range []string{"CHITOND_ROLE", "CHITOND_VALKEY_ADDR", "CHITOND_VALKEY_PASSWORD_FILE", "CHITOND_SEAL_KEYS_FILE"} {
		f := newFixture(t, RoleWorker)
		delete(f.env, key)
		f.mustFail(key)
	}
	f := newFixture(t, RoleIngress)
	delete(f.env, "CHITOND_CONSUMERS_FILE")
	f.mustFail("CHITOND_CONSUMERS_FILE")
}

// Rule 1: a named file must exist.
func TestRule1MissingFile(t *testing.T) {
	f := newFixture(t, RoleWorker)
	f.env["CHITOND_VALKEY_PASSWORD_FILE"] = filepath.Join(f.dir, "nope")
	f.mustFail("rule 1")
	f = newFixture(t, RoleWorker)
	f.env["CHITOND_CACHE_ADDR"] = "cache:6379"
	f.mustFail("CHITOND_CACHE_PASSWORD_FILE")
}

func TestBadValues(t *testing.T) {
	for key, val := range map[string]string{
		"CHITOND_ROLE": "both", "CHITOND_LOG_LEVEL": "loud", "CHITOND_SCAN_MODE": "pipe", "CHITOND_ON_LIMIT": "maybe",
		"CHITOND_ON_NOT_OPENED": "x", "CHITOND_ARCHIVES": "x", "CHITOND_SLOTS": "two", "CHITOND_LEASE": "soon",
		"CHITOND_MAX_FILE_BYTES": "12X", "CHITOND_VALKEY_TLS": "maybe", "CHITOND_LANES": "default", "CHITOND_DENY_NETS": "nonsense",
	} {
		f := newFixture(t, RoleWorker)
		f.env[key] = val
		f.mustFail(key)
	}
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]int64{"64": 64, "64K": 64 << 10, "64KiB": 64 << 10, "2G": 2 << 30, "2gib": 2 << 30, "1 M": 1 << 20, "0": 0} {
		if got, err := ParseSize(in); err != nil || got != want {
			t.Errorf("ParseSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "-1", "M", "1.5G", "9999999999999G"} {
		if _, err := ParseSize(in); err == nil {
			t.Errorf("ParseSize(%q) succeeded", in)
		}
	}
}

// Each rule 2 to 9 and 15, broken in turn.
func TestWorkerRules(t *testing.T) {
	for name, tc := range map[string]struct {
		rule string
		env  map[string]string
	}{
		"2 too big":                    {"rule 2", map[string]string{"CHITOND_MAX_FILE_BYTES": "2G"}},
		"2 zero":                       {"rule 2", map[string]string{"CHITOND_MAX_FILE_BYTES": "0"}},
		"3 overlap = chunk":            {"rule 3", map[string]string{"CHITOND_CHUNK_SIZE": "16M"}},
		"4 sum over max":               {"rule 4", map[string]string{"CHITOND_CHUNK_SIZE": "2040M"}},
		"5 chunk":                      {"rule 5", map[string]string{"CHITOND_STREAM_CHUNK": "16M"}},
		"6 total < file":               {"rule 6", map[string]string{"CHITOND_MAX_TOTAL_BYTES": "1G"}},
		"7 no slots":                   {"rule 7", map[string]string{"CHITOND_SLOTS": "0"}},
		"7 heavy = slots":              {"rule 7", map[string]string{"CHITOND_HEAVY_SLOTS": "2"}},
		"7 api > slots":                {"rule 7", map[string]string{"CHITOND_API_SLOTS": "3"}},
		"8 short lease":                {"rule 8", map[string]string{"CHITOND_LEASE": "10s"}},
		"8 lease > timeout":            {"rule 8", map[string]string{"CHITOND_JOB_TIMEOUT": "60s"}},
		"8 reap >= lease":              {"rule 8", map[string]string{"CHITOND_REAP_INTERVAL": "90s"}},
		"9 grace":                      {"rule 9", map[string]string{"CHITOND_SHUTDOWN_GRACE": "2h"}},
		"15 whole max":                 {"rule 15", map[string]string{"CHITOND_STREAM_WHOLE_MAX": "128M"}},
		"19 depth zero":                {"rule 19", map[string]string{"CHITOND_ARCHIVE_DEPTH": "0"}},
		"19 depth huge":                {"rule 19", map[string]string{"CHITOND_ARCHIVE_DEPTH": "33"}},
		"19 entries zero":              {"rule 19", map[string]string{"CHITOND_ARCHIVE_ENTRIES": "0"}},
		"19 size small":                {"rule 19", map[string]string{"CHITOND_ARCHIVE_SIZE": "1G"}},
		"19 ratio zero":                {"rule 19", map[string]string{"CHITOND_ARCHIVE_RATIO": "0"}},
		"21 spool without credentials": {"rule 21", map[string]string{"CHITOND_SPOOL": "s3://store:9000/bucket/area"}},
		"21 spool of another kind":     {"rule 21", map[string]string{"CHITOND_SPOOL": "ftp://store/bucket", "CHITOND_SPOOL_CREDENTIALS_FILE": "/etc/hostname"}},
		"21 credentials unreadable":    {"rule 21", map[string]string{"CHITOND_SPOOL": "s3://store:9000/bucket", "CHITOND_SPOOL_CREDENTIALS_FILE": "/no/such/file"}},
		"20 timeout":                   {"rule 20", map[string]string{"CHITOND_BUNDLE_TIMEOUT": "3h"}},
		"20 timeout short":             {"rule 20", map[string]string{"CHITOND_BUNDLE_TIMEOUT": "1m"}},
		"27 floor small":               {"rule 27", map[string]string{"CHITOND_SCRATCH_FLOOR": "1M"}},
		"27 limit small":               {"rule 27", map[string]string{"CHITOND_SCRATCH_LIMIT": "2G"}},
		"27 floor > limit":             {"rule 27", map[string]string{"CHITOND_SCRATCH_LIMIT": "6G", "CHITOND_SCRATCH_FLOOR": "6G"}},
		"23 lost < attempts":           {"rule 23", map[string]string{"CHITOND_MAX_LOST": "2"}},
		"15 whole > file":              {"rule 15", map[string]string{"CHITOND_STREAM_WHOLE_MAX": "2047M", "CHITOND_MAX_FILE_BYTES": "1G", "CHITOND_CHUNK_SIZE": "512M"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, RoleWorker)
			for k, v := range tc.env {
				f.env[k] = v
			}
			f.mustFail(tc.rule)
		})
	}
	// Heavy slots may be 0 (the feature off) and API slots may equal the slots.
	f := newFixture(t, RoleWorker)
	f.env["CHITOND_HEAVY_SLOTS"], f.env["CHITOND_API_SLOTS"] = "0", "2"
	if _, err := f.load(); err != nil {
		t.Fatal(err)
	}
}

// Rule 10.
func TestRule10Lanes(t *testing.T) {
	f := newFixture(t, RoleIngress)
	f.env["CHITOND_LANES"] = "default:1,bulk:5,bulk:2"
	f.mustFail("rule 10")
	f = newFixture(t, RoleIngress)
	f.env["CHITOND_LANES"] = "default:1"
	f.consumers(`[{"name":"a","secret":"` + strings.Repeat("a", 32) + `","lane":"fast"}]`)
	f.mustFail("rule 10")
	f = newFixture(t, RoleIngress)
	f.env["CHITOND_LANES"] = "fast:1"
	f.mustFail("lane default")
	f = newFixture(t, RoleIngress)
	f.env["CHITOND_LANES"] = "default:1,fast:100"
	f.consumers(`[{"name":"a","secret":"` + strings.Repeat("a", 32) + `","lane":"fast"}]`)
	if c, err := f.load(); err != nil || len(c.Lanes) != 2 {
		t.Fatalf("%v", err)
	}
	f.env["CHITOND_LANES"] = "default:0"
	f.mustFail("CHITOND_LANES")
	f.env["CHITOND_LANES"] = "default:101"
	f.mustFail("CHITOND_LANES")
}

// Rule 13.
func TestRule13Consumers(t *testing.T) {
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	for name, js := range map[string]string{
		"same name":    `[{"name":"x","secret":"` + a + `"},{"name":"x","secret":"` + b + `"}]`,
		"same secret":  `[{"name":"x","secret":"` + a + `"},{"name":"y","secret":"` + a + `"}]`,
		"short secret": `[{"name":"x","secret":"short"}]`,
		"bad name":     `[{"name":"X_Y","secret":"` + a + `"}]`,
		"long name":    `[{"name":"` + strings.Repeat("x", 33) + `","secret":"` + a + `"}]`,
	} {
		f := newFixture(t, RoleIngress)
		f.consumers(js)
		_, err := f.load()
		if err == nil || !strings.Contains(err.Error(), "rule 13") {
			t.Errorf("%s: %v", name, err)
		}
	}
	f := newFixture(t, RoleIngress)
	f.consumers(`not json`)
	f.mustFail("CHITOND_CONSUMERS_FILE")
	f.consumers(`[]`)
	f.mustFail("no consumers")
}

// Rule 17 and the "auto" share.
func TestRule17ConsumerShare(t *testing.T) {
	for n, want := range map[int]int{1: 100, 2: 40, 3: 40, 4: 30, 5: 22, 10: 10, 91: 1, 100: 1} {
		if got := autoShare(n); got != want {
			t.Errorf("autoShare(%d) = %d, want %d", n, got, want)
		}
	}
	two := `[{"name":"a","secret":"` + strings.Repeat("a", 32) + `"},{"name":"b","secret":"` + strings.Repeat("b", 32) + `"}]`
	f := newFixture(t, RoleIngress)
	f.consumers(two)
	f.env["CHITOND_QUEUE_LIMIT"] = "1000"
	c, err := f.load()
	if err != nil || c.Ingress.ConsumerShare != 40 || c.Ingress.ConsumerLimit != 400 {
		t.Fatalf("auto with two consumers: %v %+v", err, c.Ingress)
	}
	f.env["CHITOND_CONSUMER_SHARE"] = "90"
	if c, err = f.load(); err != nil || c.Ingress.ConsumerLimit != 900 {
		t.Fatalf("explicit 90 with two consumers must pass: %v", err)
	}
	f.env["CHITOND_CONSUMER_SHARE"] = "91"
	f.mustFail("rule 17")
	f.env["CHITOND_CONSUMER_SHARE"] = "0"
	f.mustFail("rule 17")
	f.env["CHITOND_CONSUMER_SHARE"] = "lots"
	f.mustFail("CHITOND_CONSUMER_SHARE")
}

// Rule 11.
func TestRule11ClamdConf(t *testing.T) {
	good := "MaxFileSize 2047M\nStreamMaxLength 2047M\nMaxScanTime 600000\n"
	for name, tc := range map[string]struct {
		conf, mode string
		ok         bool
	}{
		"good":                         {good, "path", true},
		"file too small":               {"MaxFileSize 100M\nStreamMaxLength 2047M\nMaxScanTime 600000\n", "path", false},
		"stream too small":             {"MaxFileSize 2047M\nStreamMaxLength 100M\nMaxScanTime 600000\n", "path", false},
		"scan time too short":          {"MaxFileSize 2047M\nStreamMaxLength 2047M\nMaxScanTime 120000\n", "path", false},
		"defaults only":                {"# nothing\n", "path", false},
		"stream mode needs whole file": {"MaxFileSize 2047M\nStreamMaxLength 1100M\nMaxScanTime 600000\n", "stream", false},
		"path mode needs chunk only":   {"MaxFileSize 2047M\nStreamMaxLength 1100M\nMaxScanTime 600000\n", "path", true},
	} {
		f := newFixture(t, RoleWorker)
		f.env["CHITOND_CLAMD_CONF"] = f.write("clamd.conf", tc.conf)
		f.env["CHITOND_SCAN_MODE"] = tc.mode
		_, err := f.load()
		if (err == nil) != tc.ok || (err != nil && !strings.Contains(err.Error(), "rule 11")) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

type fakeHost struct {
	free  map[string]int64
	limit int64
}

func (h fakeHost) FreeBytes(dir string) (int64, error) { return h.free[dir], nil }
func (h fakeHost) MemoryLimit() (int64, bool)          { return h.limit, h.limit > 0 }

// Rules 12 and 16.
func TestCheckHost(t *testing.T) {
	c, err := newFixture(t, RoleWorker).load()
	if err != nil {
		t.Fatal(err)
	}
	// The volume must hold one artefact of the largest size, and, with unpacking on, the minimum spool.
	need := c.Worker.MaxTotalBytes // one artefact of the largest size must fit
	if _, err := c.CheckHost(fakeHost{free: map[string]int64{"/work": need - 1}}); err == nil || !strings.Contains(err.Error(), "rule 12") {
		t.Errorf("small volume: %v", err)
	}
	lim, err := c.CheckHost(fakeHost{free: map[string]int64{"/work": need}})
	if err != nil || lim != 0 {
		t.Errorf("no memory limit: %d, %v", lim, err)
	}
	minMem := int64(2)*(128<<20+16<<20) + 128<<20
	if _, err := c.CheckHost(fakeHost{free: map[string]int64{"/work": need}, limit: minMem - 1}); err == nil || !strings.Contains(err.Error(), "rule 16") {
		t.Errorf("small memory: %v", err)
	}
	if lim, err = c.CheckHost(fakeHost{free: map[string]int64{"/work": need}, limit: 1000 << 20}); err != nil || lim != 1000<<20/100*85 {
		t.Errorf("85%%: %d, %v", lim, err)
	}
	c.Worker.EngineTmpDir = "/tmp/engine"
	if _, err := c.CheckHost(fakeHost{free: map[string]int64{"/work": need, "/tmp/engine": 1 << 20}}); err == nil || !strings.Contains(err.Error(), "rule 12") {
		t.Errorf("small engine tmp: %v", err)
	}
	// Ingress has no scratch volume.
	ing, _ := newFixture(t, RoleIngress).load()
	if _, err := ing.CheckHost(fakeHost{}); err != nil {
		t.Errorf("ingress: %v", err)
	}
}

func TestAllowedHostsAndOptions(t *testing.T) {
	f := newFixture(t, RoleWorker)
	f.env["CHITOND_ALLOWED_HOSTS"] = "a.example, *.cdn.example"
	f.env["CHITOND_DENY_NETS"] = "10.0.0.0/8,198.51.100.7"
	c, err := f.load()
	if err != nil || len(c.AllowedHosts) != 2 || c.OpenDestinations() || !denied(c, "10.2.3.4") || !denied(c, "198.51.100.7") || denied(c, "127.0.0.1") {
		t.Fatalf("%v %+v", err, c.AllowedHosts)
	}
	f.env["CHITOND_ALLOWED_HOSTS"] = "a.*.example"
	f.mustFail("CHITOND_ALLOWED_HOSTS")
	f = newFixture(t, RoleWorker)
	f.env["CHITOND_CACHE_ADDR"] = "cache:6379"
	f.env["CHITOND_CACHE_PASSWORD_FILE"] = f.write("cpw", "x")
	if c, err = f.load(); err != nil || !c.Worker.Cache.Enabled() {
		t.Fatalf("cache: %v", err)
	}
}

func parse(s string) net.IP { return net.ParseIP(s) }

func consoleFixture(t *testing.T) *fixture {
	f := newFixture(t, RoleConsole)
	f.env["CHITOND_WAIVERS"] = "true"
	f.env["CHITOND_OIDC_ISSUER"] = "https://idp.example"
	f.env["CHITOND_OIDC_CLIENT_ID"] = "chitonscan-console"
	f.env["CHITOND_OIDC_CLIENT_SECRET_FILE"] = f.write("oidc-secret", "s3cret\n")
	f.env["CHITOND_OIDC_REDIRECT_URL"] = "https://console.example/auth/callback"
	f.env["CHITOND_APPROVER_VALUE"] = "chitonscan-approvers"
	f.env["CHITOND_SESSION_KEY_FILE"] = f.write("session-key", strings.Repeat("k", 32)+"\n")
	return f
}

// FR-30: the console's defaults, and the rules it starts under.
func TestConsoleConfig(t *testing.T) {
	c, err := consoleFixture(t).load()
	if err != nil {
		t.Fatal(err)
	}
	k := c.Console
	if c.Valkey.User != "chitonscan-console" || k.ApproverClaim != "groups" || k.ApproverNameClaim != "email" ||
		k.Session != 30*time.Minute || k.FreshAuth != 5*time.Minute || k.WaiverMaxDays != 30 || c.SealKeysFile != "" {
		t.Fatalf("defaults: %+v, %+v", c, k)
	}
	for name, tc := range map[string]struct {
		want string
		env  map[string]string
	}{
		"waivers off":      {"rule 25", map[string]string{"CHITOND_WAIVERS": "false"}},
		"redirect":         {"rule 25", map[string]string{"CHITOND_OIDC_REDIRECT_URL": "https://console.example/"}},
		"fresh > session":  {"rule 25", map[string]string{"CHITOND_CONSOLE_FRESH_AUTH": "1h"}},
		"short key":        {"rule 25", map[string]string{"CHITOND_SESSION_KEY_FILE": ""}},
		"max days":         {"rule 24", map[string]string{"CHITOND_WAIVER_MAX_DAYS": "400"}},
		"no approver":      {"CHITOND_APPROVER_VALUE", map[string]string{"CHITOND_APPROVER_VALUE": ""}},
		"no issuer":        {"CHITOND_OIDC_ISSUER", map[string]string{"CHITOND_OIDC_ISSUER": ""}},
		"no client secret": {"CHITOND_OIDC_CLIENT_SECRET_FILE", map[string]string{"CHITOND_OIDC_CLIENT_SECRET_FILE": ""}},
	} {
		f := consoleFixture(t)
		for k, v := range tc.env {
			if k == "CHITOND_SESSION_KEY_FILE" {
				v = f.write("short", "tooshort\n")
			}
			f.env[k] = v
		}
		if _, err := f.load(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
	// The worker's own setting for the same length of an exception.
	w := newFixture(t, RoleWorker)
	w.env["CHITOND_WAIVER_MAX_DAYS"] = "0"
	if _, err := w.load(); err == nil || !strings.Contains(err.Error(), "rule 24") {
		t.Errorf("worker rule 24: %v", err)
	}
	if wc, err := newFixture(t, RoleWorker).load(); err != nil || wc.Worker.Waivers || wc.Worker.WaiverMaxDays != 30 {
		t.Errorf("worker defaults: %v %+v", err, wc.Worker)
	}
}

// NFR-10: every setting is documented. Every variable the code reads is in the README or in docs/settings.md, and nothing
// in docs/settings.md is a variable the code does not read.
func TestEverySettingIsDocumented(t *testing.T) {
	code := map[string]bool{}
	files, _ := filepath.Glob("*.go")
	name := regexp.MustCompile(`"(CHITOND_[A-Z0-9_]+)"`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		for _, m := range name.FindAllStringSubmatch(string(b), -1) {
			code[m[1]] = true
		}
	}
	// Some are built from a prefix: the queue's Valkey and the cache's.
	for _, p := range []string{"CHITOND_VALKEY", "CHITOND_CACHE"} {
		delete(code, p)
		for _, s := range []string{"_ADDR", "_USER", "_PASSWORD_FILE", "_TLS", "_CA_FILE"} {
			code[p+s] = true
		}
	}
	docs := ""
	for _, f := range []string{"../../README.md", "../../docs/settings.md"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		docs += string(b)
	}
	if len(code) < 80 {
		t.Fatalf("only %d settings found in the code", len(code))
	}
	for v := range code {
		if !strings.Contains(docs, v) {
			t.Errorf("%s is read by the code and documented nowhere", v)
		}
	}
	settings, _ := os.ReadFile("../../docs/settings.md")
	for _, m := range regexp.MustCompile("`(CHITOND_[A-Z0-9_]+)`").FindAllStringSubmatch(string(settings), -1) {
		if !code[m[1]] && !strings.HasPrefix(m[1], "CHITOND_CACHE_") && !strings.HasPrefix(m[1], "CHITOND_VALKEY_") {
			t.Errorf("docs/settings.md lists %s, which the code does not read", m[1])
		}
	}
}

// An unpacker has no engine, no slots and no scratch volume; it needs the spool, and the most the service may hold in it.
func unpackerFixture(t *testing.T) *fixture {
	f := newFixture(t, RoleUnpacker)
	f.env["CHITOND_SPOOL"] = "s3://store.example:9000/bucket/area?tls=false"
	f.env["CHITOND_SPOOL_CREDENTIALS_FILE"] = f.write("spool.json", `{"accessKey":"a","secretKey":"b"}`)
	f.env["CHITOND_SPOOL_LIMIT"] = "100G"
	return f
}

func TestUnpackerSettingsAndRules(t *testing.T) {
	c, err := unpackerFixture(t).load()
	if err != nil {
		t.Fatalf("a valid unpacker: %v", err)
	}
	if c.Role != RoleUnpacker || c.Worker.SpoolLimit != 100<<30 || c.Worker.Spool == "" {
		t.Fatalf("%+v", c.Worker)
	}
	// L is the largest of a bundle, a whole entry and a chunk; the minimum an archive reserves is 2 L + 1 MiB.
	if l := c.Worker.LargestItem(); l != 512<<20 {
		t.Fatalf("L = %d, want the whole-entry limit of 512 MiB", l)
	}
	if got, want := c.Worker.SpoolMin(), int64(2*(512<<20)+1<<20); got != want {
		t.Fatalf("minimum reservation = %d, want %d", got, want)
	}
	// An unpacker is not asked for anything an engine or a slot needs.
	f := unpackerFixture(t)
	f.env["CHITOND_SLOTS"] = "1"
	f.env["CHITOND_HEAVY_SLOTS"] = "5"
	if _, err := f.load(); err != nil {
		t.Fatalf("slot settings are not an unpacker's to check: %v", err)
	}
	for name, tc := range map[string]struct {
		rule string
		env  map[string]string
	}{
		"no spool":             {"rule 21", map[string]string{"CHITOND_SPOOL": ""}},
		"no credentials":       {"rule 21", map[string]string{"CHITOND_SPOOL_CREDENTIALS_FILE": ""}},
		"no limit":             {"rule 21", map[string]string{"CHITOND_SPOOL_LIMIT": ""}},
		"limit under one file": {"rule 28", map[string]string{"CHITOND_SPOOL_LIMIT": "1G"}},
		"bundle > file":        {"rule 20", map[string]string{"CHITOND_BUNDLE_BYTES": "2047M", "CHITOND_MAX_FILE_BYTES": "1G", "CHITOND_CHUNK_SIZE": "512M"}},
		"bundle zero":          {"rule 20", map[string]string{"CHITOND_BUNDLE_BYTES": "0"}},
		"entries zero":         {"rule 20", map[string]string{"CHITOND_BUNDLE_ENTRIES": "0"}},
		"grace < shutdown":     {"rule 22", map[string]string{"CHITOND_UNPACK_GRACE": "1m"}},
		"grace > timeout":      {"rule 22", map[string]string{"CHITOND_UNPACK_GRACE": "3h"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := unpackerFixture(t)
			for k, v := range tc.env {
				f.env[k] = v
			}
			f.mustFail(tc.rule)
		})
	}
}

// A worker with a spool needs its credentials; one without turns unpacking off.
func TestWorkerSpool(t *testing.T) {
	f := newFixture(t, RoleWorker)
	f.env["CHITOND_SPOOL"] = "s3://store.example:9000/bucket"
	f.env["CHITOND_SPOOL_CREDENTIALS_FILE"] = f.write("ro.json", `{"accessKey":"a","secretKey":"b"}`)
	c, err := f.load()
	if err != nil || c.Worker.Spool == "" {
		t.Fatalf("%v %+v", err, c)
	}
}
