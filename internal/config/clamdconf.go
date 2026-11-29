package config

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// ClamdLimits are the limits of a clamd.conf that a worker must fit within.
type ClamdLimits struct {
	MaxFileSize     int64
	StreamMaxLength int64
	MaxScanTime     time.Duration
}

// ReadClamdLimits reads the limits from a clamd.conf, using clamd's own
// defaults for a key that is absent. clamd.conf sizes use the same K/M/G
// convention as ParseSize; MaxScanTime is in milliseconds.
func ReadClamdLimits(path string) (ClamdLimits, error) {
	f, err := os.Open(path)
	if err != nil {
		return ClamdLimits{}, err
	}
	defer f.Close()
	l := ClamdLimits{MaxFileSize: 100 << 20, StreamMaxLength: 25 << 20, MaxScanTime: 120 * time.Second}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 2 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		switch fields[0] {
		case "MaxFileSize":
			l.MaxFileSize, err = ParseSize(fields[1])
		case "StreamMaxLength":
			l.StreamMaxLength, err = ParseSize(fields[1])
		case "MaxScanTime":
			var ms int64
			ms, err = strconv.ParseInt(fields[1], 10, 64)
			l.MaxScanTime = time.Duration(ms) * time.Millisecond
		}
		if err != nil {
			return ClamdLimits{}, fmt.Errorf("%s: %s: %w", path, fields[0], err)
		}
	}
	return l, sc.Err()
}
