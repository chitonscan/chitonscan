package main

import (
	"runtime"
	"runtime/debug"
	"syscall"
	"unsafe"
)

// execLimited becomes the program at args[0] with its address space limited to limit bytes.
//
// The limit is below what this process, a Go program, already has mapped, so that from the moment it is set nothing
// more can be mapped here: everything execve needs is made first, and nothing after it allocates.
func execLimited(args, env []string, limit uint64) error {
	path, err := syscall.BytePtrFromString(args[0])
	if err != nil {
		return err
	}
	argv, err := syscall.SlicePtrFromStrings(args)
	if err != nil {
		return err
	}
	envv, err := syscall.SlicePtrFromStrings(env)
	if err != nil {
		return err
	}
	// One P, which this goroutine holds: no other goroutine can run, and so none can fail to map memory and write a
	// fatal error, while the limit is set and execve has not yet replaced the process. The runtime's other threads are
	// idle by then.
	runtime.GOMAXPROCS(1)
	debug.SetGCPercent(-1)
	runtime.LockOSThread()
	if err := syscall.Setrlimit(syscall.RLIMIT_AS, &syscall.Rlimit{Cur: limit, Max: limit}); err != nil {
		return err
	}
	_, _, errno := syscall.RawSyscall(syscall.SYS_EXECVE,
		uintptr(unsafe.Pointer(path)),     //nolint:gosec // execve takes pointers
		uintptr(unsafe.Pointer(&argv[0])), //nolint:gosec // as above
		uintptr(unsafe.Pointer(&envv[0]))) //nolint:gosec // as above
	return errno
}
