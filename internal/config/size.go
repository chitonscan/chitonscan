package config

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// LibclamavMaxFile is the largest single file libclamav can scan: 2 GiB less
// one byte, whatever clamd.conf says.
const LibclamavMaxFile int64 = 1<<31 - 1

// ParseSize reads a byte count with an optional binary suffix: 64, 64K, 64M,
// 2G, also KiB, MiB and GiB, in either case.
func ParseSize(s string) (int64, error) {
	t := strings.TrimSpace(s)
	up := strings.ToUpper(t)
	mult := int64(1)
	for _, u := range []struct {
		suffix string
		mult   int64
	}{{"GIB", 1 << 30}, {"MIB", 1 << 20}, {"KIB", 1 << 10}, {"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10}} {
		if strings.HasSuffix(up, u.suffix) {
			mult = u.mult
			t = strings.TrimSpace(t[:len(t)-len(u.suffix)])
			break
		}
	}
	n, err := strconv.ParseInt(t, 10, 64)
	if err != nil || n < 0 || n > math.MaxInt64/mult {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return n * mult, nil
}
