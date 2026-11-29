// Package server implements chitond: the webhook front end that downloads
// an artifact, scans it with clamd and reports the verdict.
package server

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

// Policies for a clamd limit being exceeded.
const (
	OnLimitWarn   = "warn"
	OnLimitFail   = "fail"
	OnLimitIgnore = "ignore"
)

// Scan modes.
const (
	ModePath   = "path"   // clamd reads the file from a shared volume
	ModeStream = "stream" // the file is streamed to clamd over the socket
)

// Config is chitond's runtime configuration.
type Config struct {
	Listen    string
	ClamdAddr string
	Secret    string
	WorkDir   string
	ScanMode  string
	ClamdConf string // optional: clamd.conf to cross-check limits against

	// OnLimit is what to report when clamd hit one of its own limits (time,
	// size, recursion, file count) and so did not fully scan the artifact:
	//   warn    clean verdict plus a medium ChitonScan.ScanLimitExceeded finding (default)
	//   fail    critical finding, so a quarantine-mode repository blocks it
	//   ignore  plain clean verdict
	// It is never reported as malware, and never as an error (retrying the
	// same file would hit the same limit forever).
	OnLimit string

	// Size limits. libclamav cannot scan one file over 2 GiB - 1, so files
	// larger than MaxFileBytes are scanned in overlapping chunks.
	//   MaxFileBytes   scan whole at or below this size (<= LibclamavMaxFile)
	//   ChunkSize      stride between chunk starts for larger files
	//   ChunkOverlap   extra bytes each chunk shares with the next; must be at
	//                  least the longest signature span you want to catch
	//   MaxTotalBytes  refuse (report unsupported) anything larger than this
	// Invariants: ChunkSize+ChunkOverlap <= MaxFileBytes (each chunk is one
	// clamd stream), and disk needed per pod = MaxConcurrent * MaxTotalBytes.
	MaxFileBytes  int64
	ChunkSize     int64
	ChunkOverlap  int64
	MaxTotalBytes int64

	MaxConcurrent int
	JobTimeout    time.Duration
	ShutdownGrace time.Duration
}

// FromEnv reads CHITOND_* variables.
func FromEnv() (Config, error) {
	c := Config{
		Listen:        env("CHITOND_LISTEN", ":8080"),
		ClamdAddr:     env("CHITOND_CLAMD_ADDR", "unix:///run/clamd/clamd.sock"),
		Secret:        os.Getenv("CHITOND_WEBHOOK_SECRET"),
		WorkDir:       env("CHITOND_WORK_DIR", "/work"),
		ScanMode:      env("CHITOND_SCAN_MODE", ModePath),
		ClamdConf:     os.Getenv("CHITOND_CLAMD_CONF"),
		OnLimit:       env("CHITOND_ON_LIMIT", OnLimitWarn),
		MaxFileBytes:  2047 << 20,
		ChunkSize:     1 << 30,
		ChunkOverlap:  16 << 20,
		MaxTotalBytes: 4 << 30,
		MaxConcurrent: 2,
		JobTimeout:    15 * time.Minute,
		ShutdownGrace: 2 * time.Minute,
	}
	var err error
	for _, v := range []struct {
		key string
		dst *int64
	}{
		{"CHITOND_MAX_FILE_BYTES", &c.MaxFileBytes},
		{"CHITOND_CHUNK_SIZE", &c.ChunkSize},
		{"CHITOND_CHUNK_OVERLAP", &c.ChunkOverlap},
		{"CHITOND_MAX_TOTAL_BYTES", &c.MaxTotalBytes},
	} {
		if *v.dst, err = envSize(v.key, *v.dst); err != nil {
			return c, err
		}
	}
	n, err := envInt64("CHITOND_MAX_CONCURRENT", int64(c.MaxConcurrent))
	if err != nil {
		return c, err
	}
	c.MaxConcurrent = int(n)
	if c.JobTimeout, err = envDur("CHITOND_JOB_TIMEOUT", c.JobTimeout); err != nil {
		return c, err
	}
	if c.ShutdownGrace, err = envDur("CHITOND_SHUTDOWN_GRACE", c.ShutdownGrace); err != nil {
		return c, err
	}
	return c, c.Validate()
}

// Validate checks required settings.
func (c Config) Validate() error {
	switch {
	case c.Secret == "":
		return fmt.Errorf("CHITOND_WEBHOOK_SECRET is required")
	case c.ScanMode != ModePath && c.ScanMode != ModeStream:
		return fmt.Errorf("CHITOND_SCAN_MODE must be %q or %q", ModePath, ModeStream)
	case c.OnLimit != OnLimitWarn && c.OnLimit != OnLimitFail && c.OnLimit != OnLimitIgnore:
		return fmt.Errorf("CHITOND_ON_LIMIT must be %q, %q or %q", OnLimitWarn, OnLimitFail, OnLimitIgnore)
	case c.MaxConcurrent < 1:
		return fmt.Errorf("CHITOND_MAX_CONCURRENT must be >= 1")
	case c.MaxFileBytes < 1 || c.MaxFileBytes > LibclamavMaxFile:
		return fmt.Errorf("CHITOND_MAX_FILE_BYTES must be 1..%d (libclamav cannot scan larger files)", LibclamavMaxFile)
	case c.ChunkSize < 1:
		return fmt.Errorf("CHITOND_CHUNK_SIZE must be >= 1")
	case c.ChunkOverlap < 0 || c.ChunkOverlap >= c.ChunkSize:
		return fmt.Errorf("CHITOND_CHUNK_OVERLAP must be >= 0 and smaller than the chunk size")
	case c.ChunkSize+c.ChunkOverlap > c.MaxFileBytes:
		return fmt.Errorf("chunk size + overlap (%d) must not exceed CHITOND_MAX_FILE_BYTES (%d)", c.ChunkSize+c.ChunkOverlap, c.MaxFileBytes)
	case c.MaxTotalBytes < 1:
		return fmt.Errorf("CHITOND_MAX_TOTAL_BYTES must be >= 1")
	}
	return nil
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envSize(k string, def int64) (int64, error) {
	v := os.Getenv(k)
	if v == "" {
		return def, nil
	}
	n, err := ParseSize(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", k, err)
	}
	return n, nil
}

func envInt64(k string, def int64) (int64, error) {
	v := os.Getenv(k)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", k, err)
	}
	return n, nil
}

func envDur(k string, def time.Duration) (time.Duration, error) {
	v := os.Getenv(k)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", k, err)
	}
	return d, nil
}
