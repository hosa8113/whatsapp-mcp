//go:build !unix

package main

// No RLIMIT_NOFILE on this platform (Windows); the value is validated but
// not enforced.
const openFilesLimitEnforced = false

var (
	getrlimitNofile = func() (uint64, uint64, error) { return 0, 0, nil }
	setrlimitNofile = func(soft, hard uint64) error { return nil }
)
