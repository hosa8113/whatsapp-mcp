//go:build unix

package main

import "syscall"

const openFilesLimitEnforced = true

// Replaced in tests. syscall.Setrlimit also makes child processes inherit
// the new limit (the Go runtime otherwise restores the limit it found at
// startup for children).
var (
	getrlimitNofile = func() (uint64, uint64, error) {
		var r syscall.Rlimit
		err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &r)
		return uint64(r.Cur), uint64(r.Max), err
	}
	setrlimitNofile = func(soft, hard uint64) error {
		return syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: soft, Max: hard})
	}
)
