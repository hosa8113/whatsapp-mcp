//go:build linux

package main

import (
	"syscall"
	"unsafe"
)

// terminalQuery succeeds only for a terminal (TCGETS). Replaced in tests.
var terminalQuery = func(fd uintptr) error {
	var t syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(unsafe.Pointer(&t))); errno != 0 {
		return errno
	}
	return nil
}
