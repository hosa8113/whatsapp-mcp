//go:build linux

package main

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// Never follow a symlink (os.Root itself follows symlinks inside the root),
// never block on a FIFO, never inherit the descriptor.
const sessionLockOpenFlags = syscall.O_RDWR | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC

// testHookAfterSessionLock lets tests replace the file between locking and
// the identity check. No-op in production.
var testHookAfterSessionLock = func() {}

// acquireSessionLock opens or creates session.lock in the store directory
// and takes flock(LOCK_EX|LOCK_NB) on it. It never waits, never retries a
// held lock, never truncates, repairs or deletes the file. After locking,
// the path must still name the locked file; a later swap of the path is not
// prevented (see README, Session lock).
func acquireSessionLock(root *os.Root) (*os.File, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, &sessionLockError{"store directory cannot be opened: " + osErrorKind(err)}
	}
	defer dir.Close()
	f, err := openSessionLockFile(int(dir.Fd()))
	if err != nil {
		return nil, err
	}
	if err := lockAndVerify(root, f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// openSessionLockFile opens an existing lock file, or creates a new one
// exclusively (O_EXCL never follows a symlink and never reuses a file).
func openSessionLockFile(dirfd int) (*os.File, error) {
	fd, err := syscall.Openat(dirfd, sessionLockName, sessionLockOpenFlags, 0)
	if errors.Is(err, syscall.ENOENT) {
		fd, err = syscall.Openat(dirfd, sessionLockName, sessionLockOpenFlags|syscall.O_CREAT|syscall.O_EXCL, 0o600)
		if errors.Is(err, syscall.EEXIST) { // created by a concurrent start: open it once, the lock decides
			fd, err = syscall.Openat(dirfd, sessionLockName, sessionLockOpenFlags, 0)
		}
	}
	switch {
	case err == nil:
		return os.NewFile(uintptr(fd), sessionLockName), nil
	case errors.Is(err, syscall.ELOOP):
		return nil, &sessionLockError{sessionLockName + " must not be a symlink"}
	case errors.Is(err, syscall.ENXIO):
		return nil, &sessionLockError{sessionLockName + " is not a regular file"}
	default:
		return nil, &sessionLockError{sessionLockName + " cannot be opened: " + osErrorKind(err)}
	}
}

func lockAndVerify(root *os.Root, f *os.File) error {
	opened, err := f.Stat()
	if err != nil {
		return &sessionLockError{sessionLockName + " cannot be inspected"}
	}
	if err := checkSessionLockInfo(opened); err != nil {
		return err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return errSessionLocked
		}
		return &sessionLockError{sessionLockName + " cannot be locked"}
	}
	testHookAfterSessionLock()
	locked, err := f.Stat()
	if err != nil {
		return &sessionLockError{sessionLockName + " cannot be inspected"}
	}
	if err := checkSessionLockInfo(locked); err != nil {
		return err
	}
	current, err := root.Lstat(sessionLockName)
	if err != nil || current.Mode()&fs.ModeSymlink != 0 || !os.SameFile(locked, current) {
		return &sessionLockError{sessionLockName + " was replaced while it was locked"}
	}
	return nil
}
