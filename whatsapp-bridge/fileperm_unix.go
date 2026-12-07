//go:build unix

package main

import (
	"os"
	"syscall"
)

// unixPermissionsEnforced reports whether mode bits are a meaningful access
// control on this platform.
const unixPermissionsEnforced = true

// Extra open flags for reading untrusted upload files: do not block on FIFOs.
const uploadOpenFlags = syscall.O_NONBLOCK

// Open flags for the token file: never follow a symlink, never block.
const tokenFileOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// setPrivateUmask makes every file and directory created by this process
// (including SQLite WAL/SHM/journal files) inaccessible to group and others.
func setPrivateUmask() {
	syscall.Umask(0o077)
}

// ownedByCurrentUser reports (owned, supported).
func ownedByCurrentUser(fi os.FileInfo) (bool, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false, false
	}
	return int(st.Uid) == os.Getuid(), true
}

// linkCount reports (number of hard links, supported).
func linkCount(fi os.FileInfo) (uint64, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Nlink), true
}
