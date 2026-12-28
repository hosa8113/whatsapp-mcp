package main

import (
	"fmt"
	"os"
	"testing"
)

// TestMain keeps the real RLIMIT_NOFILE of the test process unchanged:
// in-process tests (e.g. runHealthcheck) see a simulated limit, real limits
// are only changed in helper processes (WA_TEST_HELPER). The real limit is
// compared before and after all tests.
func TestMain(m *testing.M) {
	if os.Getenv("WA_TEST_HELPER") != "" {
		os.Exit(m.Run())
	}
	realGet := getrlimitNofile
	soft, hard, err := realGet()
	if err != nil {
		fmt.Fprintln(os.Stderr, "TestMain: RLIMIT_NOFILE cannot be read")
		os.Exit(1)
	}
	simSoft, simHard := soft, hard
	getrlimitNofile = func() (uint64, uint64, error) { return simSoft, simHard, nil }
	setrlimitNofile = func(s, h uint64) error { simSoft, simHard = s, h; return nil }
	code := m.Run()
	if s, h, err := realGet(); err != nil || s != soft || h != hard {
		fmt.Fprintf(os.Stderr, "TestMain: the test process's RLIMIT_NOFILE changed (%d/%d -> %d/%d)\n", soft, hard, s, h)
		code = 1
	}
	os.Exit(code)
}
