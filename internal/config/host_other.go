//go:build !linux

package config

import "errors"

// OSHost is only implemented on Linux, where the worker runs.
type OSHost struct{}

// FreeBytes is not available here.
func (OSHost) FreeBytes(string) (int64, error) {
	return 0, errors.New("not supported on this platform")
}

// MemoryLimit is not available here.
func (OSHost) MemoryLimit() (int64, bool) { return 0, false }

// VolumeBytes is not available here.
func (OSHost) VolumeBytes(string) (int64, int64, error) {
	return 0, 0, errors.New("not supported on this platform")
}
