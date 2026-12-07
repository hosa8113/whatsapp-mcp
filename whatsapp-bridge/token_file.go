package main

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	envBridgeTokenFile = "WHATSAPP_BRIDGE_TOKEN_FILE"

	// A hex token from `openssl rand -hex 32` is 65 bytes with the newline.
	maxTokenFileBytes = 1024
)

// testHookBeforeTokenOpen lets tests replace the file between inspection
// and opening. No-op in production.
var testHookBeforeTokenOpen = func() {}

// loadBridgeToken returns the validated token from exactly one source:
// WHATSAPP_BRIDGE_TOKEN or WHATSAPP_BRIDGE_TOKEN_FILE. Errors name the
// variable, never the token or the file path.
func loadBridgeToken(getenv func(string) string) (string, error) {
	_, hasToken := lookup(getenv, envBridgeToken)
	path, hasFile := lookup(getenv, envBridgeTokenFile)
	switch {
	case hasToken && hasFile:
		return "", fmt.Errorf("set either %s or %s, not both", envBridgeToken, envBridgeTokenFile)
	case hasFile:
		token, err := readTokenFile(path)
		if err != nil {
			return "", err
		}
		if err := validateToken(token, envBridgeTokenFile); err != nil {
			return "", err
		}
		return token, nil
	default:
		token := getenv(envBridgeToken)
		if token == "" {
			return "", fmt.Errorf("%s or %s is required (generate a token with: openssl rand -hex 32)", envBridgeToken, envBridgeTokenFile)
		}
		if err := validateToken(token, envBridgeToken); err != nil {
			return "", err
		}
		return token, nil
	}
}

// readTokenFile reads a secret file that must be an absolute path to a
// regular file (no symlink as last component, no FIFO, device or socket)
// owned by the current user, without group/other permissions and without
// additional hard links. The file is checked with Lstat before opening (so
// devices and FIFOs are never opened) and again on the open descriptor;
// both must be the same file, so a swap between check and open is detected.
// Exactly one trailing newline is removed; anything else is validated as
// part of the token.
func readTokenFile(path string) (string, error) {
	if strings.IndexFunc(path, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return "", fmt.Errorf("%s contains control characters", envBridgeTokenFile)
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%s must be an absolute path", envBridgeTokenFile)
	}
	before, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("%s cannot be read: %s", envBridgeTokenFile, osErrorKind(err))
	}
	if err := checkTokenFileInfo(before); err != nil {
		return "", err
	}
	testHookBeforeTokenOpen()
	f, err := os.OpenFile(path, os.O_RDONLY|tokenFileOpenFlags, 0)
	if err != nil {
		return "", fmt.Errorf("%s cannot be opened: %s", envBridgeTokenFile, osErrorKind(err))
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("%s cannot be inspected: %s", envBridgeTokenFile, osErrorKind(err))
	}
	if !os.SameFile(before, opened) {
		return "", fmt.Errorf("%s was replaced while it was opened", envBridgeTokenFile)
	}
	if err := checkTokenFileInfo(opened); err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxTokenFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("%s cannot be read: %s", envBridgeTokenFile, osErrorKind(err))
	}
	if len(data) > maxTokenFileBytes {
		return "", fmt.Errorf("%s is larger than %d bytes", envBridgeTokenFile, maxTokenFileBytes)
	}
	token := strings.TrimSuffix(string(data), "\n")
	if token == "" {
		return "", fmt.Errorf("%s is empty", envBridgeTokenFile)
	}
	return token, nil
}

func checkTokenFileInfo(fi os.FileInfo) error {
	if fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s must not be a symlink", envBridgeTokenFile)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s must be a regular file", envBridgeTokenFile)
	}
	if fi.Size() > maxTokenFileBytes {
		return fmt.Errorf("%s is larger than %d bytes", envBridgeTokenFile, maxTokenFileBytes)
	}
	if owned, supported := ownedByCurrentUser(fi); supported && !owned {
		return fmt.Errorf("%s is not owned by the user running this process", envBridgeTokenFile)
	}
	if n, supported := linkCount(fi); supported && n > 1 {
		return fmt.Errorf("%s must not have additional hard links", envBridgeTokenFile)
	}
	if unixPermissionsEnforced && fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s must not be accessible to group or others (chmod 600 or 400)", envBridgeTokenFile)
	}
	return nil
}
