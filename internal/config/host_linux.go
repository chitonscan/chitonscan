//go:build linux

package config

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

// OSHost reads the real machine.
type OSHost struct{}

// FreeBytes is the space available to an unprivileged process.
func (OSHost) FreeBytes(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

// MemoryLimit reads the container's control group, version 2 then version 1.
func (OSHost) MemoryLimit() (int64, bool) {
	for _, p := range []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		// "max" does not parse; version 1 reports a huge number for no limit.
		if err != nil || n <= 0 || n >= 1<<60 {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

// VolumeBytes is the free and the total size of the volume holding dir.
func (OSHost) VolumeBytes(dir string) (free, size int64, err error) {
	var st syscall.Statfs_t
	if err = syscall.Statfs(dir, &st); err != nil {
		return 0, 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), int64(st.Blocks) * int64(st.Bsize), nil
}
