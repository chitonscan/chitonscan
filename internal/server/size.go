package server

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// LibclamavMaxFile is the largest single file libclamav can scan (2 GiB - 1),
// whatever clamd.conf says. It is the hard ceiling for CHITOND_MAX_FILE_BYTES.
const LibclamavMaxFile int64 = 1<<31 - 1

// ParseSize reads a byte count with an optional binary suffix: 64, 64K, 64M,
// 2G (also KiB/MiB/GiB). clamd.conf uses the same K/M/G convention.
func ParseSize(s string) (int64, error) {
	t := strings.TrimSpace(s)
	mult := int64(1)
	for _, u := range []struct {
		suffix string
		mult   int64
	}{{"GIB", 1 << 30}, {"MIB", 1 << 20}, {"KIB", 1 << 10}, {"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10}} {
		if strings.HasSuffix(strings.ToUpper(t), u.suffix) {
			mult = u.mult
			t = strings.TrimSpace(t[:len(t)-len(u.suffix)])
			break
		}
	}
	n, err := strconv.ParseInt(t, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return n * mult, nil
}

// ClamdLimits returns the per-file and stream limits configured in a
// clamd.conf (clamd's defaults, 100M, when a key is absent).
func ClamdLimits(path string) (maxFile, streamMax int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	maxFile, streamMax = 100<<20, 100<<20
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 2 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		switch fields[0] {
		case "MaxFileSize":
			maxFile, err = ParseSize(fields[1])
		case "StreamMaxLength":
			streamMax, err = ParseSize(fields[1])
		}
		if err != nil {
			return 0, 0, fmt.Errorf("%s: %w", path, err)
		}
	}
	return maxFile, streamMax, sc.Err()
}

// CheckAgainstClamd fails if the configured limits exceed what clamd accepts.
func (c Config) CheckAgainstClamd() error {
	if c.ClamdConf == "" {
		return nil
	}
	maxFile, streamMax, err := ClamdLimits(c.ClamdConf)
	if err != nil {
		return err
	}
	if c.MaxFileBytes > maxFile {
		return fmt.Errorf("CHITOND_MAX_FILE_BYTES %d exceeds clamd MaxFileSize %d", c.MaxFileBytes, maxFile)
	}
	if c.ChunkSize+c.ChunkOverlap > streamMax {
		return fmt.Errorf("chunk size + overlap %d exceeds clamd StreamMaxLength %d", c.ChunkSize+c.ChunkOverlap, streamMax)
	}
	return nil
}
