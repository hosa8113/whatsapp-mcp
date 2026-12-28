package main

import (
	"fmt"
	"regexp"
	"strconv"
)

const (
	envMaxOpenFiles = "WHATSAPP_MAX_OPEN_FILES"

	// The bridge needs a few dozen descriptors (databases, sockets, media
	// files, REST connections); 1024 leaves room without allowing runaway use.
	defaultMaxOpenFiles = 1024
	minMaxOpenFiles     = 256
	maxMaxOpenFiles     = 65536
)

var maxOpenFilesPattern = regexp.MustCompile(`^[1-9][0-9]{0,5}$`)

// loadMaxOpenFiles reads WHATSAPP_MAX_OPEN_FILES: unset or empty means the
// default; anything but a decimal integer in range is an error (no sign,
// no leading zeros, no "unlimited").
func loadMaxOpenFiles(getenv func(string) string) (uint64, error) {
	raw := getenv(envMaxOpenFiles)
	if raw == "" {
		return defaultMaxOpenFiles, nil
	}
	v, err := strconv.ParseUint(raw, 10, 64)
	if !maxOpenFilesPattern.MatchString(raw) || err != nil || v < minMaxOpenFiles || v > maxMaxOpenFiles {
		return 0, fmt.Errorf("%s must be an integer between %d and %d", envMaxOpenFiles, minMaxOpenFiles, maxMaxOpenFiles)
	}
	return v, nil
}

// openFilesTarget returns the soft and hard RLIMIT_NOFILE to set: never
// above the configured limit, never above an existing limit (RLIM_INFINITY
// is the largest value, so min handles it), soft never above hard.
func openFilesTarget(limit, soft, hard uint64) (uint64, uint64) {
	newHard := minUint64(limit, hard)
	return minUint64(minUint64(limit, soft), newHard), newHard
}

func minUint64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

// applyOpenFilesLimit lowers RLIMIT_NOFILE and verifies the result. It needs
// no privileges because it never raises the limit it finds. That is the
// limit after the Go runtime's start-up adjustment: a soft limit inherited
// below hard-1 was already raised before main and is not restored here.
func applyOpenFilesLimit(limit uint64) (uint64, uint64, error) {
	if !openFilesLimitEnforced {
		return 0, 0, nil
	}
	soft, hard, err := getrlimitNofile()
	if err != nil {
		return 0, 0, fmt.Errorf("open files limit cannot be read")
	}
	wantSoft, wantHard := openFilesTarget(limit, soft, hard)
	if err := setrlimitNofile(wantSoft, wantHard); err != nil {
		return 0, 0, fmt.Errorf("open files limit cannot be set")
	}
	gotSoft, gotHard, err := getrlimitNofile()
	if err != nil || gotSoft != wantSoft || gotHard != wantHard {
		return 0, 0, fmt.Errorf("open files limit was not applied")
	}
	return gotSoft, gotHard, nil
}
