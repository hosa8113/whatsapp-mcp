package main

// S1 session generation: every bridge start that passed the schema guard
// raises a counter in the store directory, under the session lock and before
// any database is opened for writing or WhatsApp is contacted. The deployment
// registry compares it with the value it last observed, so starts outside the
// wrapper (direct engine commands, restarts after a reboot or crash, a bridge
// run directly on the volume) are noticed. The healthcheck never touches it.
// An unsafe or unreadable counter stops the bridge; it is never repaired.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

const (
	sessionGenerationName   = "session.generation"
	sessionGenerationPrefix = "whatsapp-mcp-session-generation 1 "
	maxSessionGeneration    = 1 << 62
	maxGenerationFileBytes  = 64
)

var sessionGenerationLine = regexp.MustCompile(`^whatsapp-mcp-session-generation 1 (0|[1-9][0-9]{0,18})\n$`)

// readSessionGeneration returns 0 for a missing counter.
func readSessionGeneration(root *os.Root) (uint64, error) {
	fi, err := root.Lstat(sessionGenerationName)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("cannot inspect %s: %s", sessionGenerationName, osErrorKind(err))
	}
	if err := checkGenerationInfo(fi); err != nil {
		return 0, err
	}
	f, err := root.OpenFile(sessionGenerationName, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0, fmt.Errorf("cannot open %s: %s", sessionGenerationName, osErrorKind(err))
	}
	defer f.Close()
	if ofi, err := f.Stat(); err != nil || !os.SameFile(fi, ofi) || checkGenerationInfo(ofi) != nil {
		return 0, fmt.Errorf("%s changed while it was read", sessionGenerationName)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxGenerationFileBytes+1))
	if err != nil {
		return 0, fmt.Errorf("cannot read %s: %s", sessionGenerationName, osErrorKind(err))
	}
	m := sessionGenerationLine.FindSubmatch(data)
	if m == nil {
		return 0, fmt.Errorf("%s has an unexpected content (never repaired automatically)", sessionGenerationName)
	}
	n, err := strconv.ParseUint(string(m[1]), 10, 64)
	if err != nil || n >= maxSessionGeneration {
		return 0, fmt.Errorf("%s is out of range", sessionGenerationName)
	}
	return n, nil
}

func checkGenerationInfo(fi os.FileInfo) error {
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", sessionGenerationName)
	}
	if owned, supported := ownedByCurrentUser(fi); !supported || !owned {
		return fmt.Errorf("%s is not owned by the current user", sessionGenerationName)
	}
	if fi.Mode()&(fs.ModePerm|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0o600 {
		return fmt.Errorf("%s must have mode 0600", sessionGenerationName)
	}
	if n, supported := linkCount(fi); !supported || n != 1 {
		return fmt.Errorf("%s must have exactly one link", sessionGenerationName)
	}
	if fi.Size() > maxGenerationFileBytes {
		return fmt.Errorf("%s is too large", sessionGenerationName)
	}
	return nil
}

// advanceSessionGeneration raises the counter by one: a new private file is
// written and synced, renamed over the old one, and the directory is synced.
func advanceSessionGeneration(root *os.Root) (uint64, error) {
	// a temporary file left by an interrupted update: the counter may not be the
	// last one written (never repaired or removed automatically)
	d, err := root.Open(".")
	if err != nil {
		return 0, fmt.Errorf("cannot list the store directory: %s", osErrorKind(err))
	}
	names, err := d.Readdirnames(-1)
	d.Close()
	if err != nil {
		return 0, fmt.Errorf("cannot list the store directory: %s", osErrorKind(err))
	}
	for _, n := range names {
		if strings.HasPrefix(n, "."+sessionGenerationName+"-") {
			return 0, fmt.Errorf("a temporary %s file exists (interrupted update); never removed automatically", sessionGenerationName)
		}
	}
	current, err := readSessionGeneration(root)
	if err != nil {
		return 0, err
	}
	next := current + 1
	if next >= maxSessionGeneration {
		return 0, fmt.Errorf("%s is out of range", sessionGenerationName)
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return 0, errors.New("no randomness for a temporary file name")
	}
	tmp := "." + sessionGenerationName + "-" + hex.EncodeToString(suffix) + ".tmp"
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return 0, fmt.Errorf("cannot create the new %s: %s", sessionGenerationName, osErrorKind(err))
	}
	data := []byte(sessionGenerationPrefix + strconv.FormatUint(next, 10) + "\n")
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Chmod(0o600)
	}
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		root.Remove(tmp) // only this run's own temporary file
		return 0, fmt.Errorf("cannot write the new %s: %s", sessionGenerationName, osErrorKind(werr))
	}
	if err := root.Rename(tmp, sessionGenerationName); err != nil {
		root.Remove(tmp)
		return 0, fmt.Errorf("cannot replace %s: %s", sessionGenerationName, osErrorKind(err))
	}
	d, err = root.Open(".")
	if err == nil {
		err = d.Sync()
		d.Close()
	}
	if err != nil {
		// the counter may or may not be durable: stop (counted as used)
		return 0, fmt.Errorf("cannot sync the store directory after raising %s: %s", sessionGenerationName, osErrorKind(err))
	}
	return next, nil
}
