package main

import (
	"errors"
	"io/fs"
	"os"
)

// sessionLockName is the lock file in WHATSAPP_STORE_DIR. It is never
// deleted: deleting it while a bridge holds the lock would let a second
// bridge lock a new file with the same name and open the same session.
const sessionLockName = "session.lock"

// errSessionLocked: another process holds the lock on this session.
var errSessionLocked = errors.New("session is in use by another process")

// sessionLockError carries a fixed reason without paths or OS error text.
type sessionLockError struct{ reason string }

func (e *sessionLockError) Error() string { return e.reason }

var errSessionLockUnsupported = &sessionLockError{"session lock is not supported on this platform"}

// heldSessionLock keeps the locked file reachable until the process exits.
// An unreachable *os.File is closed by its finalizer, which would release
// the lock; it is therefore never closed or released explicitly. The kernel
// releases it when the process ends (also after SIGKILL or a crash), after
// every database handle and background goroutine of the process is gone.
var heldSessionLock *os.File

// lockSession takes the exclusive session lock for the rest of the process
// lifetime. It must run before any file in the store directory is created,
// changed or opened, and before WhatsApp or the REST listener are started.
func lockSession(root *os.Root) error {
	f, err := acquireSessionLock(root)
	if err != nil {
		return err
	}
	heldSessionLock = f
	return nil
}

// checkSessionLockInfo accepts only a regular file of the current user with
// mode 0600 and exactly one link. An unsafe existing file is never repaired.
func checkSessionLockInfo(fi os.FileInfo) error {
	if fi.Mode()&fs.ModeSymlink != 0 {
		return &sessionLockError{sessionLockName + " must not be a symlink"}
	}
	if !fi.Mode().IsRegular() {
		return &sessionLockError{sessionLockName + " is not a regular file"}
	}
	if owned, supported := ownedByCurrentUser(fi); !supported || !owned {
		return &sessionLockError{sessionLockName + " is not owned by the current user"}
	}
	if fi.Mode()&(fs.ModePerm|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0o600 {
		return &sessionLockError{sessionLockName + " must have mode 0600"}
	}
	if n, supported := linkCount(fi); !supported || n != 1 {
		return &sessionLockError{sessionLockName + " must have exactly one link"}
	}
	return nil
}

// sessionLockReason is the log-safe reason of a lock failure.
func sessionLockReason(err error) string {
	var le *sessionLockError
	if errors.As(err, &le) {
		return le.reason
	}
	return "session lock failed"
}
