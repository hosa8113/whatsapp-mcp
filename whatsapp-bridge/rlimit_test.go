package main

import (
	"errors"
	"testing"
)

func TestLoadMaxOpenFiles(t *testing.T) {
	ok := map[string]uint64{"": 1024, "1024": 1024, "256": 256, "65536": 65536, "4096": 4096}
	for raw, want := range ok {
		got, err := loadMaxOpenFiles(func(string) string { return raw })
		if err != nil || got != want {
			t.Errorf("%q: got %d, %v", raw, got, err)
		}
	}
	for _, raw := range []string{"abc", "-1", "0", "255", "65537", "01024", "+1024", " 1024", "1024 ", "1e3", "1024.0",
		"0x400", "unlimited", "infinity", "18446744073709551615", "99999999999999999999999", "1_024", "１０２４"} {
		if _, err := loadMaxOpenFiles(func(string) string { return raw }); err == nil {
			t.Errorf("%q accepted", raw)
		} else if raw != "" && len(raw) > 2 && contains(err.Error(), raw) {
			t.Errorf("%q echoed in the error", raw)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestOpenFilesTarget(t *testing.T) {
	const inf = ^uint64(0)
	for _, c := range []struct{ limit, soft, hard, wantSoft, wantHard uint64 }{
		{1024, 1048576, 1048576, 1024, 1024}, // container default: lowered
		{1024, 512, 1048576, 512, 1024},      // lower soft limit kept
		{1024, 512, 800, 512, 800},           // lower hard limit kept
		{1024, 1024, 1024, 1024, 1024},
		{65536, 1024, 1024, 1024, 1024}, // never raised
		{1024, inf, inf, 1024, 1024},    // RLIM_INFINITY
		{1024, 2000, inf, 1024, 1024},
		{1024, inf, 4096, 1024, 1024},
		{4096, 300, 600, 300, 600},
	} {
		s, h := openFilesTarget(c.limit, c.soft, c.hard)
		if s != c.wantSoft || h != c.wantHard {
			t.Errorf("%+v: got %d/%d", c, s, h)
		}
		if s > c.soft || h > c.hard || s > h {
			t.Errorf("%+v: a limit was raised", c)
		}
	}
}

func fakeRlimit(t *testing.T, soft, hard uint64) *[]uint64 {
	t.Helper()
	oldGet, oldSet := getrlimitNofile, setrlimitNofile
	t.Cleanup(func() { getrlimitNofile, setrlimitNofile = oldGet, oldSet })
	var calls []uint64
	getrlimitNofile = func() (uint64, uint64, error) { return soft, hard, nil }
	setrlimitNofile = func(s, h uint64) error { calls = append(calls, s, h); soft, hard = s, h; return nil }
	return &calls
}

func TestApplyOpenFilesLimit(t *testing.T) {
	if !openFilesLimitEnforced {
		t.Skip("not enforced on this platform")
	}
	calls := fakeRlimit(t, 1048576, 1048576)
	s, h, err := applyOpenFilesLimit(1024)
	if err != nil || s != 1024 || h != 1024 || len(*calls) != 2 || (*calls)[0] != 1024 || (*calls)[1] != 1024 {
		t.Fatalf("got %d/%d %v, setrlimit calls %v", s, h, err, *calls)
	}

	fakeRlimit(t, 1048576, 1048576)
	setrlimitNofile = func(s, h uint64) error { return errors.New("EPERM") }
	if _, _, err := applyOpenFilesLimit(1024); err == nil {
		t.Fatal("setrlimit failure ignored")
	}

	fakeRlimit(t, 1048576, 1048576)
	setrlimitNofile = func(s, h uint64) error { return nil } // reports success, changes nothing
	if _, _, err := applyOpenFilesLimit(1024); err == nil {
		t.Fatal("unchanged effective limit accepted")
	}

	fakeRlimit(t, 1048576, 1048576)
	getrlimitNofile = func() (uint64, uint64, error) { return 0, 0, errors.New("EFAULT") }
	if _, _, err := applyOpenFilesLimit(1024); err == nil {
		t.Fatal("getrlimit failure ignored")
	}
}
