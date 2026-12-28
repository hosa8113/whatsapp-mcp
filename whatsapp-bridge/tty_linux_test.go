//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// openPTY returns a synthetic pseudo terminal (master, slave) without new
// dependencies: /dev/ptmx, TIOCSPTLCK, TIOCGPTN.
func openPTY(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo terminal available: %v", err)
	}
	t.Cleanup(func() { master.Close() })
	unlock := int32(0)
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); e != 0 {
		t.Fatal(e)
	}
	var n uint32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); e != 0 {
		t.Fatal(e)
	}
	slave, err := os.OpenFile("/dev/pts/"+strconv.Itoa(int(n)), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { slave.Close() })
	return master, slave
}

func TestIsInteractiveTerminal(t *testing.T) {
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	if fi, _ := devNull.Stat(); fi.Mode()&os.ModeCharDevice == 0 {
		t.Fatal("precondition: /dev/null is a character device")
	}
	file, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	closed, err := os.Create(filepath.Join(t.TempDir(), "closed"))
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	for name, f := range map[string]*os.File{
		"/dev/null": devNull, "regular file": file, "pipe (write end)": w, "pipe (read end)": r,
		"closed descriptor": closed, "invalid descriptor": os.NewFile(^uintptr(0)>>1, "invalid"), "nil": nil,
	} {
		if isInteractiveTerminal(f) {
			t.Errorf("%s detected as a terminal", name)
		}
	}

	_, slave := openPTY(t)
	if !isInteractiveTerminal(slave) {
		t.Fatal("pseudo terminal not detected")
	}
	old := terminalQuery
	defer func() { terminalQuery = old }()
	terminalQuery = func(uintptr) error { return errors.New("query failed") }
	if isInteractiveTerminal(slave) {
		t.Fatal("a failed terminal query must not count as a terminal")
	}
}

// An unpaired bridge without a terminal on stdout (pipe, /dev/null, file)
// refuses pairing before any connection: no REST listener, no pairing, no
// QR output. Runs isolated: the network safety does not depend on this.
func TestBridgeUnpairedWithoutTerminalNeverPairs(t *testing.T) {
	for _, kind := range []string{"pipe", "/dev/null", "file"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			var out *os.File
			switch kind {
			case "/dev/null":
				f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				out = f
			case "file":
				f, err := os.Create(filepath.Join(base, "stdout"))
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				out = f
			}
			res := runIsolatedBridge(t, base, out)
			if res.code != 1 || indexOf(res.events, "pairing_requires_terminal") < 0 {
				t.Fatalf("exit %d, events %v", res.code, res.events)
			}
			for _, forbidden := range []string{"rest_listening", "pairing_started", "pairing_qr_displayed", "whatsapp_start_failed"} {
				if indexOf(res.events, forbidden) >= 0 {
					t.Fatalf("%s with stdout %s: %v", forbidden, kind, res.events)
				}
			}
			if res.stdout != "" {
				t.Fatal("output on stdout")
			}
			if kind == "file" {
				if data, _ := os.ReadFile(filepath.Join(base, "stdout")); len(data) != 0 {
					t.Fatal("output written to the stdout file")
				}
			}
		})
	}
}

func TestRunRejectsUnknownSubcommand(t *testing.T) {
	base := t.TempDir()
	res, err := launchIsolated(t, isolatedOptions{payload: "run-args", base: base, args: "no-such-command"})
	if err != nil || res.code != 2 || !strings.Contains(res.stderr, "Usage") {
		t.Fatalf("unknown subcommand: %v exit %d", err, res.code)
	}
}
