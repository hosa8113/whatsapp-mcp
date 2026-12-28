//go:build !linux

package main

import "os"

// Only the Linux implementation is tested. Elsewhere the bridge refuses to
// start instead of opening the session without a lock.
func acquireSessionLock(root *os.Root) (*os.File, error) {
	return nil, errSessionLockUnsupported
}
