package config

import (
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/chitonscan/chitonscan/internal/spool"
)

// workerRules are the start-up rules that apply to a worker and need no look
// at the host. Rule 11 reads clamd.conf; rules 12 and 16 are in CheckHost.
var workerRules = []rule{
	{2, func(c *Config) string {
		if w := c.Worker; w.MaxFileBytes < 1 || w.MaxFileBytes > LibclamavMaxFile {
			return fmt.Sprintf("CHITOND_MAX_FILE_BYTES must be 1 to %d (2 GiB less one byte), not %d", LibclamavMaxFile, w.MaxFileBytes)
		}
		return ""
	}},
	{3, func(c *Config) string {
		if w := c.Worker; w.ChunkSize < 1 || w.ChunkOverlap < 0 || w.ChunkOverlap >= w.ChunkSize {
			return "CHITOND_CHUNK_OVERLAP must be at least 0 and less than CHITOND_CHUNK_SIZE, which must be at least 1"
		}
		return ""
	}},
	{4, func(c *Config) string {
		if w := c.Worker; w.ChunkSize+w.ChunkOverlap > w.MaxFileBytes {
			return fmt.Sprintf("CHITOND_CHUNK_SIZE plus CHITOND_CHUNK_OVERLAP (%d) exceeds CHITOND_MAX_FILE_BYTES (%d)", w.ChunkSize+w.ChunkOverlap, w.MaxFileBytes)
		}
		return ""
	}},
	{5, func(c *Config) string {
		w := c.Worker
		if w.StreamChunk <= w.ChunkOverlap || w.StreamChunk+w.ChunkOverlap > w.MaxFileBytes {
			return "CHITOND_STREAM_CHUNK must be greater than CHITOND_CHUNK_OVERLAP, and the two together at most CHITOND_MAX_FILE_BYTES"
		}
		return ""
	}},
	{6, func(c *Config) string {
		if w := c.Worker; w.MaxTotalBytes < w.MaxFileBytes {
			return "CHITOND_MAX_TOTAL_BYTES must be at least CHITOND_MAX_FILE_BYTES"
		}
		return ""
	}},
	{7, func(c *Config) string {
		w := c.Worker
		switch {
		case w.Slots < 1:
			return "CHITOND_SLOTS must be at least 1"
		case w.HeavySlots < 0 || (w.HeavySlots != 0 && w.HeavySlots > w.Slots-1):
			return "CHITOND_HEAVY_SLOTS must be 0 or at most CHITOND_SLOTS less one"
		case w.APISlots < 0 || w.APISlots > w.Slots:
			return "CHITOND_API_SLOTS must be at most CHITOND_SLOTS"
		}
		return ""
	}},
	{8, func(c *Config) string {
		w := c.Worker
		switch {
		case w.Lease < 30*time.Second:
			return "CHITOND_LEASE must be at least 30 seconds"
		case w.Lease >= w.JobTimeout:
			return "CHITOND_LEASE must be less than CHITOND_JOB_TIMEOUT"
		case w.ReapInterval <= 0 || w.ReapInterval >= w.Lease:
			return "CHITOND_REAP_INTERVAL must be positive and less than CHITOND_LEASE"
		}
		return ""
	}},
	{9, func(c *Config) string {
		if w := c.Worker; w.ShutdownGrace >= w.JobTimeout {
			return "CHITOND_SHUTDOWN_GRACE must be less than CHITOND_JOB_TIMEOUT"
		}
		return ""
	}},
	{11, checkClamdConf},
	{15, func(c *Config) string {
		w := c.Worker
		if w.StreamWholeMax > w.MaxFileBytes || w.StreamWholeMax <= w.StreamChunk+w.ChunkOverlap {
			return "CHITOND_STREAM_WHOLE_MAX must be at most CHITOND_MAX_FILE_BYTES and greater than CHITOND_STREAM_CHUNK plus CHITOND_CHUNK_OVERLAP"
		}
		return ""
	}},
	{19, func(c *Config) string {
		w := c.Worker
		switch {
		case w.ArchiveDepth < 1 || w.ArchiveDepth > 32:
			return fmt.Sprintf("CHITOND_ARCHIVE_DEPTH must be 1 to 32, not %d", w.ArchiveDepth)
		case w.ArchiveEntries < 1:
			return fmt.Sprintf("CHITOND_ARCHIVE_ENTRIES must be at least 1, not %d", w.ArchiveEntries)
		case w.ArchiveSize < w.MaxFileBytes:
			return "CHITOND_ARCHIVE_SIZE must be at least CHITOND_MAX_FILE_BYTES, or an archive could not hold one maximal entry"
		case w.ArchiveRatio < 1:
			return fmt.Sprintf("CHITOND_ARCHIVE_RATIO must be at least 1, not %d", w.ArchiveRatio)
		case w.ArchiveRatioAfter < 0:
			return fmt.Sprintf("CHITOND_ARCHIVE_RATIO_AFTER must be at least 0, not %d", w.ArchiveRatioAfter)
		}
		return ""
	}},
	{20, func(c *Config) string {
		w := c.Worker
		if w.BundleTimeout >= w.JobTimeout {
			return "CHITOND_BUNDLE_TIMEOUT must be less than CHITOND_JOB_TIMEOUT"
		}
		floor := 5 * time.Minute
		if w.ClamdConf != "" {
			if lim, err := ReadClamdLimits(w.ClamdConf); err == nil && lim.MaxScanTime > floor {
				floor = lim.MaxScanTime
			}
		}
		if w.BundleTimeout < floor {
			return fmt.Sprintf("CHITOND_BUNDLE_TIMEOUT (%s) is below the engine's scan-time limit (%s)", w.BundleTimeout, floor)
		}
		return ""
	}},
	{24, func(c *Config) string {
		if d := c.Worker.WaiverMaxDays; d < 1 || d > 365 {
			return fmt.Sprintf("CHITOND_WAIVER_MAX_DAYS must be 1 to 365, not %d", d)
		}
		return ""
	}},
	{23, func(c *Config) string {
		if w := c.Worker; w.MaxLost < w.MaxAttempts {
			return "CHITOND_MAX_LOST must be at least CHITOND_MAX_ATTEMPTS"
		}
		return ""
	}},
	{21, checkSpool},
	{27, func(c *Config) string {
		w := c.Worker
		if w.ScratchFloor < 64<<20 {
			return "CHITOND_SCRATCH_FLOOR must be at least 64 MiB"
		}
		if w.ScratchLimit != 0 {
			if need := w.ScratchNeed(); w.ScratchLimit < need {
				return fmt.Sprintf("CHITOND_SCRATCH_LIMIT (%d) is below what rule 12 requires (%d)", w.ScratchLimit, need)
			}
			if w.ScratchFloor >= w.ScratchLimit-ScratchMargin {
				return "CHITOND_SCRATCH_FLOOR must be less than the scratch ledger's total"
			}
		}
		return ""
	}},
}

// checkSpool is rule 21: with a spool, the credentials for it are present and the setting is one that this build can open. An
// unpacker also states the most the service may hold.
func checkSpool(c *Config) string {
	w := c.Worker
	if w.Spool == "" {
		if c.Role == RoleUnpacker {
			return "CHITOND_SPOOL must be set on an unpacker"
		}
		return ""
	}
	if _, err := spool.ParseS3(w.Spool); err != nil {
		return err.Error()
	}
	if w.SpoolCredentialsFile == "" {
		return "CHITOND_SPOOL_CREDENTIALS_FILE must be set when CHITOND_SPOOL is"
	}
	if _, err := os.Stat(w.SpoolCredentialsFile); err != nil {
		return "CHITOND_SPOOL_CREDENTIALS_FILE cannot be read"
	}
	if c.Role == RoleUnpacker && w.SpoolLimit <= 0 {
		return "CHITOND_SPOOL_LIMIT must be set on an unpacker, to the most the service may hold in the spool"
	}
	return ""
}

// LargestItem is L: the largest item the unpacker writes. A bundle is at most the larger of CHITOND_BUNDLE_BYTES and
// CHITOND_STREAM_WHOLE_MAX, and a chunk is at most CHITOND_STREAM_CHUNK plus CHITOND_CHUNK_OVERLAP.
func (w Worker) LargestItem() int64 {
	return max(w.BundleBytes, w.StreamWholeMax, w.StreamChunk+w.ChunkOverlap)
}

// SpoolMin is what an archive reserves at least: one closed item being scanned and one being built, so that the walk can always
// go on, and a megabyte for the tar headers.
func (w Worker) SpoolMin() int64 { return 2*w.LargestItem() + 1<<20 }

// workerRule is a rule that a worker and an unpacker share.
func workerRule(n int) rule {
	for _, r := range workerRules {
		if r.n == n {
			return r
		}
	}
	panic(fmt.Sprintf("no worker rule %d", n))
}

// unpackerRules are the start-up rules of an unpacker, which has no engine, no slots and no scratch volume.
var unpackerRules = []rule{
	workerRule(2), workerRule(3), workerRule(4), workerRule(5), workerRule(6), workerRule(8), workerRule(9), workerRule(15),
	workerRule(19),
	{20, func(c *Config) string {
		w := c.Worker
		switch {
		case w.BundleBytes < 1 || w.BundleBytes > w.MaxFileBytes:
			return "CHITOND_BUNDLE_BYTES must be at least 1 and at most CHITOND_MAX_FILE_BYTES"
		case w.BundleEntries < 1:
			return fmt.Sprintf("CHITOND_BUNDLE_ENTRIES must be at least 1, not %d", w.BundleEntries)
		}
		return ""
	}},
	{21, checkSpool},
	{22, func(c *Config) string {
		if w := c.Worker; w.UnpackGrace < w.ShutdownGrace || w.UnpackGrace > w.JobTimeout {
			return "CHITOND_UNPACK_GRACE must be at least CHITOND_SHUTDOWN_GRACE and at most CHITOND_JOB_TIMEOUT"
		}
		return ""
	}},
	{23, func(c *Config) string {
		if w := c.Worker; w.MaxLost < w.MaxAttempts {
			return "CHITOND_MAX_LOST must be at least CHITOND_MAX_ATTEMPTS"
		}
		return ""
	}},
	{24, func(c *Config) string {
		if d := c.Worker.WaiverMaxDays; d < 1 || d > 365 {
			return fmt.Sprintf("CHITOND_WAIVER_MAX_DAYS must be 1 to 365, not %d", d)
		}
		return ""
	}},
	{28, func(c *Config) string {
		w := c.Worker
		if need := w.MaxFileBytes + w.SpoolMin(); w.SpoolLimit < need {
			return fmt.Sprintf("CHITOND_SPOOL_LIMIT (%d) is below CHITOND_MAX_FILE_BYTES + 2 x L + 1 MiB (%d), the most one staged archive reserves", w.SpoolLimit, need)
		}
		return ""
	}},
}

func checkClamdConf(c *Config) string {
	w := c.Worker
	if w.ClamdConf == "" {
		return ""
	}
	lim, err := ReadClamdLimits(w.ClamdConf)
	if err != nil {
		return fmt.Sprintf("CHITOND_CLAMD_CONF cannot be read: %v", err)
	}
	needStream := w.ChunkSize + w.ChunkOverlap
	if w.ScanMode == ModeStream && w.MaxFileBytes > needStream {
		needStream = w.MaxFileBytes
	}
	switch {
	case lim.MaxFileSize < w.MaxFileBytes:
		return fmt.Sprintf("clamd MaxFileSize (%d) is below CHITOND_MAX_FILE_BYTES (%d)", lim.MaxFileSize, w.MaxFileBytes)
	case lim.StreamMaxLength < needStream:
		return fmt.Sprintf("clamd StreamMaxLength (%d) is below the %d bytes this worker streams", lim.StreamMaxLength, needStream)
	case lim.MaxScanTime < 5*time.Minute:
		return fmt.Sprintf("clamd MaxScanTime (%s) is below 5 minutes", lim.MaxScanTime)
	}
	return ""
}

// ScratchMargin is what the scratch ledger leaves of the volume for what is not a job's.
const ScratchMargin = 64 << 20

// ScratchNeed is what start-up rule 12 requires of the scratch volume: room for one artefact of the largest size, so that any
// artefact that has to be staged fits alone. Jobs share what the volume holds by reservation, so a bigger volume stages more
// at once.
func (w Worker) ScratchNeed() int64 { return w.MaxTotalBytes }

// Host is what the start-up rules need to know about the machine. It is an
// interface so the rules can be tested without a real volume or cgroup.
type Host interface {
	// FreeBytes is the free space of the volume holding dir.
	FreeBytes(dir string) (int64, error)
	// MemoryLimit is the container's memory limit; ok is false when it has none or cannot be read.
	MemoryLimit() (limit int64, ok bool)
}

// CheckHost checks rules 12 and 16, which look at the machine, and, on a
// worker whose container has a memory limit, returns the soft limit to give
// the Go runtime (85% of it), or 0 when none should be set.
func (c *Config) CheckHost(h Host) (goMemLimit int64, err error) {
	if c.Role != RoleWorker {
		return 0, nil
	}
	w := c.Worker
	free, err := h.FreeBytes(w.WorkDir)
	if err != nil {
		return 0, fmt.Errorf("rule 12: cannot read the free space of CHITOND_WORK_DIR: %w", err)
	}
	if need := w.ScratchNeed(); free < need {
		return 0, fmt.Errorf("rule 12: CHITOND_WORK_DIR has %d bytes free, and at least %d are needed: CHITOND_MAX_TOTAL_BYTES, and with CHITOND_UNPACK the minimum spool of 2 x CHITOND_MAX_FILE_BYTES + CHITOND_BUNDLE_BYTES + 1 MiB", free, need)
	}
	if w.EngineTmpDir != "" {
		free, err := h.FreeBytes(w.EngineTmpDir)
		if err != nil {
			return 0, fmt.Errorf("rule 12: cannot read the free space of CHITOND_ENGINE_TMP_DIR: %w", err)
		}
		per := w.ChunkSize + w.ChunkOverlap
		if w.StreamWholeMax > per {
			per = w.StreamWholeMax
		}
		if need := int64(w.Slots) * per; free < need {
			return 0, fmt.Errorf("rule 12: CHITOND_ENGINE_TMP_DIR has %d bytes free, %d are needed", free, need)
		}
	}
	limit, ok := h.MemoryLimit()
	if !ok {
		return 0, nil
	}
	need := int64(w.Slots)*(w.StreamChunk+w.ChunkOverlap) + 128<<20
	if limit < need {
		return 0, fmt.Errorf("rule 16: the container memory limit is %d bytes, CHITOND_SLOTS x (CHITOND_STREAM_CHUNK + CHITOND_CHUNK_OVERLAP) + 128 MiB needs %d", limit, need)
	}
	return limit / 100 * 85, nil
}

// ApplyMemoryLimit sets the Go runtime's soft memory limit unless GOMEMLIMIT
// is set.
func ApplyMemoryLimit(limit int64) {
	if limit > 0 && os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(limit)
	}
}

// consoleRules are the start-up rules of the approval console.
var consoleRules = []rule{
	{24, func(c *Config) string {
		if d := c.Console.WaiverMaxDays; d < 1 || d > 365 {
			return fmt.Sprintf("CHITOND_WAIVER_MAX_DAYS must be 1 to 365, not %d", d)
		}
		return ""
	}},
	{25, func(c *Config) string {
		k := c.Console
		switch {
		case !k.Waivers:
			return "CHITOND_WAIVERS must be true for the console to start"
		case !strings.HasSuffix(k.OIDCRedirectURL, "/auth/callback"):
			return "CHITOND_OIDC_REDIRECT_URL must end /auth/callback"
		case k.FreshAuth > k.Session || k.FreshAuth <= 0 || k.Session <= 0:
			return "CHITOND_CONSOLE_FRESH_AUTH must be positive and at most CHITOND_CONSOLE_SESSION"
		}
		if b, err := os.ReadFile(k.SessionKeyFile); err != nil || len(strings.TrimRight(string(b), "\r\n")) < 32 {
			return "CHITOND_SESSION_KEY_FILE must hold a key of at least 32 bytes"
		}
		return ""
	}},
}
