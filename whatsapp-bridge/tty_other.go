//go:build !linux

package main

import "errors"

// No tested terminal query on this platform: never a terminal, so pairing
// refuses to start (fail closed).
var terminalQuery = func(fd uintptr) error {
	return errors.New("terminal detection not supported on this platform")
}
