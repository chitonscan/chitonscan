package config

import "time"

// The constants of the system design's table, each added by the work package that first uses it, with the table's
// value. A constant is never read from the environment.
const (
	// TaskTimeout is the task library's limit on one task, the longest scan.timeout allowed.
	TaskTimeout = 24 * time.Hour
)
