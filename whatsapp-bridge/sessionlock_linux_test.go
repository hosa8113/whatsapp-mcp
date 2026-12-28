//go:build linux

package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// holder starts a hold helper on store and waits until it holds the lock.
type holder struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
}

func startHolder(t *testing.T, store string) *holder {
	t.Helper()
	cmd := helperCmd("hold", "WA_TEST_STORE="+store)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h := &holder{cmd, stdin}
	t.Cleanup(func() {
		if h.cmd.ProcessState == nil {
			h.cmd.Process.Kill()
			h.cmd.Wait()
		}
	})
	sc := bufio.NewScanner(stdout)
	for _, want := range []string{"locked", "gc-done"} {
		if !sc.Scan() || sc.Text() != want {
			t.Fatalf("holder: expected %q, got %q", want, sc.Text())
		}
	}
	go io.Copy(io.Discard, stdout)
	return h
}

func tryOther(t *testing.T, store string) string {
	t.Helper()
	out, err := helperCmd("try", "WA_TEST_STORE="+store).Output()
	if err != nil {
		t.Fatalf("try helper: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func privateDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "store")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func openRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func inode(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Ino
}

func TestSessionLockCreatesPrivateFile(t *testing.T) {
	store := privateDir(t)
	syscall.Umask(0o022) // the file mode must not depend on the umask
	defer setPrivateUmask()
	f, err := acquireSessionLock(openRoot(t, store))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fi, err := os.Lstat(filepath.Join(store, sessionLockName))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode() != 0o600 || fi.Sys().(*syscall.Stat_t).Nlink != 1 || fi.Size() != 0 {
		t.Fatalf("lock file: mode %v, links %d, size %d", fi.Mode(), fi.Sys().(*syscall.Stat_t).Nlink, fi.Size())
	}
	if flags, _ := fcntlGetfd(f); flags&syscall.FD_CLOEXEC == 0 {
		t.Fatal("lock descriptor is inherited by child processes")
	}
}

func fcntlGetfd(f *os.File) (int, error) {
	r, _, e := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_GETFD, 0)
	if e != 0 {
		return 0, e
	}
	return int(r), nil
}

func TestSessionLockReusesExistingFileWithoutTruncating(t *testing.T) {
	store := privateDir(t)
	path := filepath.Join(store, sessionLockName)
	if err := os.WriteFile(path, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := inode(t, path)
	f, err := acquireSessionLock(openRoot(t, store))
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	data, _ := os.ReadFile(path)
	if inode(t, path) != before || string(data) != "synthetic" {
		t.Fatal("existing lock file was replaced or truncated")
	}
}

func TestSessionLockAcrossProcesses(t *testing.T) {
	store, other := privateDir(t), privateDir(t)
	h := startHolder(t, store)

	start := time.Now()
	if got := tryOther(t, store); got != "locked-by-other" {
		t.Fatalf("second process on the same session: %q", got)
	}
	_, err := acquireSessionLock(openRoot(t, store))
	if !errors.Is(err, errSessionLocked) {
		t.Fatalf("second open file description in this process: %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("a held lock must fail immediately, not wait")
	}
	if got := tryOther(t, other); got != "acquired" {
		t.Fatalf("separate session directory: %q", got)
	}
	h.stdin.Close()
	if err := h.cmd.Wait(); err != nil {
		t.Fatalf("holder: %v", err)
	}
}

func TestSessionLockReleasedWhenProcessEnds(t *testing.T) {
	for _, end := range []string{"exit", "SIGTERM", "SIGKILL"} {
		t.Run(end, func(t *testing.T) {
			store := privateDir(t)
			h := startHolder(t, store)
			ino := inode(t, filepath.Join(store, sessionLockName))
			if got := tryOther(t, store); got != "locked-by-other" {
				t.Fatalf("while held: %q", got)
			}
			switch end {
			case "exit":
				h.stdin.Close()
			case "SIGTERM":
				h.cmd.Process.Signal(syscall.SIGTERM)
			case "SIGKILL":
				h.cmd.Process.Kill()
			}
			h.cmd.Wait()
			if got := tryOther(t, store); got != "acquired" {
				t.Fatalf("after %s: %q", end, got)
			}
			if inode(t, filepath.Join(store, sessionLockName)) != ino {
				t.Fatal("restart must reuse the unchanged lock file")
			}
		})
	}
}

func TestSessionLockRefusesUnsafeFiles(t *testing.T) {
	cases := map[string]func(t *testing.T, store, lock string){
		"symlink to a regular file": func(t *testing.T, store, lock string) {
			os.WriteFile(filepath.Join(store, "target"), nil, 0o600)
			os.Symlink("target", lock)
		},
		"dangling symlink": func(t *testing.T, store, lock string) { os.Symlink("missing", lock) },
		"hard link": func(t *testing.T, store, lock string) {
			os.WriteFile(lock, nil, 0o600)
			os.Link(lock, filepath.Join(store, "second-link"))
		},
		"fifo":      func(t *testing.T, store, lock string) { syscall.Mkfifo(lock, 0o600) },
		"directory": func(t *testing.T, store, lock string) { os.Mkdir(lock, 0o700) },
		"socket": func(t *testing.T, store, lock string) {
			l, err := net.Listen("unix", lock)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { l.Close() })
		},
		"mode 0640": func(t *testing.T, store, lock string) { os.WriteFile(lock, nil, 0o600); os.Chmod(lock, 0o640) },
		"mode 0700": func(t *testing.T, store, lock string) { os.WriteFile(lock, nil, 0o600); os.Chmod(lock, 0o700) },
		"mode 0400": func(t *testing.T, store, lock string) { os.WriteFile(lock, nil, 0o600); os.Chmod(lock, 0o400) },
		"setgid": func(t *testing.T, store, lock string) {
			os.WriteFile(lock, nil, 0o600)
			os.Chmod(lock, 0o600|os.ModeSetgid)
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			store := privateDir(t)
			lock := filepath.Join(store, sessionLockName)
			setup(t, store, lock)
			before, _ := os.Lstat(lock)
			done := make(chan error, 1)
			go func() {
				f, err := acquireSessionLock(openRoot(t, store))
				if f != nil {
					f.Close()
				}
				done <- err
			}()
			select {
			case err := <-done:
				var le *sessionLockError
				if !errors.As(err, &le) || strings.Contains(err.Error(), store) {
					t.Fatalf("expected a path-free lock error, got %v", err)
				}
				// refused when opening, never by following the link first
				if strings.Contains(name, "symlink") && !strings.Contains(err.Error(), "must not be a symlink") {
					t.Fatalf("symlink not refused when opening: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("opening the lock file blocked")
			}
			after, _ := os.Lstat(lock)
			if before.Mode() != after.Mode() {
				t.Fatal("an unsafe lock file must never be repaired")
			}
			if _, err := os.Lstat(filepath.Join(store, "missing")); err == nil {
				t.Fatal("a dangling symlink target was created")
			}
		})
	}
}

type fakeOwnerInfo struct{ os.FileInfo }

func (f fakeOwnerInfo) Sys() any {
	st := *f.FileInfo.Sys().(*syscall.Stat_t)
	st.Uid++
	return &st
}

func TestSessionLockRefusesForeignOwner(t *testing.T) {
	store := privateDir(t)
	lock := filepath.Join(store, sessionLockName)
	os.WriteFile(lock, nil, 0o600)
	fi, _ := os.Lstat(lock)
	if err := checkSessionLockInfo(fi); err != nil {
		t.Fatalf("own file: %v", err)
	}
	if err := checkSessionLockInfo(fakeOwnerInfo{fi}); err == nil || !strings.Contains(err.Error(), "owned") {
		t.Fatalf("foreign owner: %v", err)
	}
}

func TestSessionLockUnwritableStoreDir(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	store := privateDir(t)
	os.Chmod(store, 0o500)
	defer os.Chmod(store, 0o700)
	if _, err := acquireSessionLock(openRoot(t, store)); err == nil || errors.Is(err, errSessionLocked) {
		t.Fatalf("expected an open error, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(store, sessionLockName)); err == nil {
		t.Fatal("lock file created in a read-only directory")
	}
}

func TestSessionLockDetectsSwapBeforeIdentityCheck(t *testing.T) {
	for _, swap := range []string{"regular file", "symlink", "removed"} {
		t.Run(swap, func(t *testing.T) {
			store := privateDir(t)
			lock := filepath.Join(store, sessionLockName)
			testHookAfterSessionLock = func() {
				os.Rename(lock, filepath.Join(store, "old"))
				switch swap {
				case "regular file":
					os.WriteFile(lock, nil, 0o600)
				case "symlink":
					os.Symlink("old", lock)
				}
			}
			defer func() { testHookAfterSessionLock = func() {} }()
			f, err := acquireSessionLock(openRoot(t, store))
			if f != nil {
				f.Close()
			}
			if err == nil || !strings.Contains(err.Error(), "replaced") {
				t.Fatalf("expected the swap to be detected, got %v", err)
			}
		})
	}
}

// Documented boundary: the identity check runs once. A process that can
// write the store directory and replaces session.lock after it was locked
// lets a second bridge lock the new file. Never delete or replace the file.
func TestSessionLockSwapAfterAcquisitionIsNotDetected(t *testing.T) {
	store := privateDir(t)
	h := startHolder(t, store)
	lock := filepath.Join(store, sessionLockName)
	os.Rename(lock, filepath.Join(store, "old"))
	os.WriteFile(lock, nil, 0o600)
	if got := tryOther(t, store); got != "acquired" {
		t.Fatalf("documented limitation changed: %q", got)
	}
	h.stdin.Close()
	h.cmd.Wait()
}

func TestHealthcheckTakesNoSessionLock(t *testing.T) {
	base := t.TempDir()
	store := filepath.Join(base, "store")
	env := map[string]string{
		"WHATSAPP_BRIDGE_TOKEN": syntheticToken(t), "WHATSAPP_BRIDGE_PORT": freePort(t),
		"WHATSAPP_STORE_DIR": store, "WHATSAPP_MEDIA_DOWNLOAD_DIR": filepath.Join(base, "dl"),
		"WHATSAPP_MEDIA_UPLOAD_DIR": filepath.Join(base, "ul"),
	}
	var out bytes.Buffer
	if code := runHealthcheck(nil, func(k string) string { return env[k] }, &out); code != healthExitUnhealthy {
		t.Fatalf("healthcheck without a bridge: exit %d", code)
	}
	if _, err := os.Lstat(store); err == nil {
		t.Fatal("healthcheck created the store directory")
	}

	// Next to a bridge that holds the lock: still no lock attempt, no file change
	os.Mkdir(store, 0o700)
	h := startHolder(t, store)
	before, _ := os.Lstat(filepath.Join(store, sessionLockName))
	runHealthcheck(nil, func(k string) string { return env[k] }, &out)
	after, _ := os.Lstat(filepath.Join(store, sessionLockName))
	entries, _ := os.ReadDir(store)
	if !os.SameFile(before, after) || before.ModTime() != after.ModTime() || len(entries) != 1 {
		t.Fatal("healthcheck touched the store directory")
	}
	h.stdin.Close()
	h.cmd.Wait()
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

func TestBridgeRefusesLockedSessionWithoutTouchingIt(t *testing.T) {
	base := t.TempDir()
	store := filepath.Join(base, "store")
	os.Mkdir(store, 0o700)
	// Synthetic session file with too open permissions: a bridge that changed
	// session data before locking would tighten them to 0600.
	session := filepath.Join(store, sessionDBName)
	os.WriteFile(session, []byte("SYNTHETIC-SESSION"), 0o600)
	os.Chmod(session, 0o640)
	before, _ := os.Lstat(session)
	h := startHolder(t, store)

	res := runIsolatedBridge(t, base, nil)
	if res.code != 1 || indexOf(res.events, "session_locked") < 0 {
		t.Fatalf("expected exit 1 with session_locked, got %d %v", res.code, res.events)
	}
	for _, forbidden := range []string{"session_lock_acquired", "rest_listening", "device_created", "whatsapp_session_start", "runtime_permissions_tightened"} {
		if indexOf(res.events, forbidden) >= 0 {
			t.Fatalf("locked bridge continued: %s in %v", forbidden, res.events)
		}
	}
	after, _ := os.Lstat(session)
	data, _ := os.ReadFile(session)
	if after.Mode() != before.Mode() || after.ModTime() != before.ModTime() || string(data) != "SYNTHETIC-SESSION" {
		t.Fatal("the locked bridge changed session data")
	}
	entries, _ := os.ReadDir(store)
	if len(entries) != 2 { // whatsapp.db and session.lock, no sidecars, no new files
		t.Fatalf("store directory changed: %d entries", len(entries))
	}
	if _, err := os.Lstat(filepath.Join(base, "messages", messagesDBName)); err == nil {
		t.Fatal("the locked bridge created messages.db")
	}

	h.cmd.Process.Kill()
	h.cmd.Wait()
	os.Remove(session) // a fresh synthetic session for the unlocked start
	res = runIsolatedBridge(t, base, nil)
	lock, open := indexOf(res.events, "session_lock_acquired"), indexOf(res.events, "whatsapp_session_start")
	limit := indexOf(res.events, "open_files_limit")
	if res.code != 1 || limit < 0 || lock < 0 || open < 0 || !(limit < lock && lock < open) ||
		indexOf(res.events, "pairing_requires_terminal") < 0 {
		t.Fatalf("unlocked start: exit %d, events %v", res.code, res.events)
	}
	if indexOf(res.events, "rest_listening") >= 0 {
		t.Fatal("unpaired bridge without a terminal opened the REST listener")
	}
}

func TestBridgeRefusesUnsafeLockFile(t *testing.T) {
	base := t.TempDir()
	store := filepath.Join(base, "store")
	os.Mkdir(store, 0o700)
	os.Symlink("elsewhere", filepath.Join(store, sessionLockName))
	res := runIsolatedBridge(t, base, nil)
	if res.code != 1 || indexOf(res.events, "session_lock_failed") < 0 || indexOf(res.events, "session_locked") >= 0 {
		t.Fatalf("expected session_lock_failed, got %d %v", res.code, res.events)
	}
	if _, err := os.Lstat(filepath.Join(store, sessionDBName)); err == nil {
		t.Fatal("whatsapp.db created without the lock")
	}
}

// leaseHelper holds a read lease on the lock file: a conflicting open blocks
// until the lease is broken unless it uses O_NONBLOCK.
func leaseHelper() {
	signal.Ignore(syscall.SIGIO)
	f, err := os.Open(filepath.Join(os.Getenv("WA_TEST_STORE"), sessionLockName))
	if err != nil {
		os.Exit(10)
	}
	if _, _, e := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_SETLEASE, syscall.F_RDLCK); e != 0 {
		os.Stdout.WriteString("no-lease\n")
		os.Exit(0)
	}
	os.Stdout.WriteString("leased\n")
	io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

// Opening the lock file never waits: a lease held by another process makes
// the open fail at once (O_NONBLOCK) instead of blocking until the lease
// break time.
func TestSessionLockOpenDoesNotBlock(t *testing.T) {
	store := privateDir(t)
	if err := os.WriteFile(filepath.Join(store, sessionLockName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := helperCmd("lease", "WA_TEST_STORE="+store)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close(); cmd.Process.Kill(); cmd.Wait() })
	line, _ := bufio.NewReader(stdout).ReadString('\n')
	if line != "leased\n" {
		t.Fatalf("lease helper: %q", line)
	}
	done := make(chan error, 1)
	go func() {
		f, err := acquireSessionLock(openRoot(t, store))
		if f != nil {
			f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		var le *sessionLockError
		if !errors.As(err, &le) {
			t.Fatalf("expected a lock error while the lease is held, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("opening the lock file blocked on a lease")
	}
}

// A limit that cannot be set stops the bridge before the session lock and
// any database.
func TestBridgeStopsWhenOpenFilesLimitFails(t *testing.T) {
	base := t.TempDir()
	res, err := launchIsolated(t, isolatedOptions{payload: "bridge-setrlimit-fails", base: base, env: bridgeEnv(t, base)})
	if err != nil {
		t.Fatal(err)
	}
	if res.code != 1 || indexOf(res.events, "open_files_limit_failed") < 0 || indexOf(res.events, "session_lock_acquired") >= 0 {
		t.Fatalf("exit %d, events %v", res.code, res.events)
	}
	if _, err := os.Stat(filepath.Join(base, "store", sessionLockName)); err == nil {
		t.Fatal("lock file created after the limit failed")
	}
}

func holdHelper() {
	root, err := os.OpenRoot(os.Getenv("WA_TEST_STORE"))
	if err != nil {
		os.Exit(10)
	}
	if err := lockSession(root); err != nil {
		os.Stdout.WriteString("error " + sessionLockReason(err) + "\n")
		os.Exit(11)
	}
	os.Stdout.WriteString("locked\n")
	for i := 0; i < 3; i++ { // the lock must survive garbage collection (finalizers)
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
	}
	os.Stdout.WriteString("gc-done\n")
	io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

func tryHelper() {
	root, err := os.OpenRoot(os.Getenv("WA_TEST_STORE"))
	if err != nil {
		os.Exit(10)
	}
	if _, err := acquireSessionLock(root); errors.Is(err, errSessionLocked) {
		os.Stdout.WriteString("locked-by-other\n")
	} else if err != nil {
		os.Stdout.WriteString("error " + sessionLockReason(err) + "\n")
	} else {
		os.Stdout.WriteString("acquired\n")
	}
	os.Exit(0)
}
