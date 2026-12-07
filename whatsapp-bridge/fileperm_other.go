//go:build !unix

package main

import "os"

// On non-Unix platforms (Windows) mode bits are not an access control.
// Protection of the runtime directories must be configured with ACLs.
const unixPermissionsEnforced = false

const uploadOpenFlags = 0

const tokenFileOpenFlags = 0

func setPrivateUmask() {}

func ownedByCurrentUser(fi os.FileInfo) (bool, bool) { return false, false }

func linkCount(fi os.FileInfo) (uint64, bool) { return 0, false }
