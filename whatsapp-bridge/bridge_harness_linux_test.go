//go:build linux

package main

// The only way tests may run the real bridge (run / runBridge): in a helper
// process inside its own, empty network namespace. Network safety never
// depends on the code under test (terminal detection, session lock,
// configuration validation, early exits):
//
//  1. launchIsolated starts the helper only through
//     `unshare --user --map-root-user --net`; without unshare it fails
//     closed and starts nothing.
//  2. isolatedHelper verifies the isolation inside the helper (own network
//     namespace, only lo, no routes except the kernel's IPv6 reject routes,
//     no sockets or unexpected descriptors) before it calls run; otherwise
//     it exits with isolationFailedExit without running the bridge.
//  3. TestBridgeStartsOnlyThroughIsolatedHelper rejects any other call of
//     run or runBridge in the test files.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const isolationFailedExit = 97

var (
	unsharePath     = "/usr/bin/unshare"
	errNoIsolation  = errors.New("network isolation cannot be established (BLOCKED: the bridge was not started)")
	isolatedTimeout = 60 * time.Second
)

// TestHelperProcess dispatches helper processes (the test binary re-executed
// with WA_TEST_HELPER set). Only "isolated" may run the bridge.
func TestHelperProcess(t *testing.T) {
	switch os.Getenv("WA_TEST_HELPER") {
	case "":
		return
	case "isolated":
		os.Exit(isolatedHelper())
	case "hold":
		holdHelper()
	case "try":
		tryHelper()
	case "rlimit":
		rlimitHelper()
	case "rlimit-exec":
		rlimitExecHelper()
	case "healthcheck":
		healthcheckHelper()
	case "lease":
		leaseHelper()
	}
	os.Exit(12)
}

// isolatedHelper: verify the isolation first; only then run the payload.
func isolatedHelper() int {
	if err := verifyIsolation(os.Getenv("WA_TEST_PARENT_NETNS")); err != nil {
		fmt.Fprintln(os.Stderr, "ISOLATION-FAILED: "+err.Error())
		return isolationFailedExit
	}
	switch os.Getenv("WA_TEST_PAYLOAD") {
	case "sentinel":
		fmt.Println("SENTINEL-RAN")
		return 0
	case "probe-net":
		probeNetwork()
		return 0
	case "bridge":
		return run(nil)
	case "bridge-setrlimit-fails":
		setrlimitNofile = func(uint64, uint64) error { return syscall.EPERM }
		return run(nil)
	case "run-args":
		return run(strings.Fields(os.Getenv("WA_TEST_ARGS")))
	}
	return 13
}

// verifyIsolation reads the network state of this process and checks it.
func verifyIsolation(parentNS string) error {
	own, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return errors.New("own network namespace unknown")
	}
	read := func(p string) (string, error) {
		b, err := os.ReadFile(p)
		return string(b), err
	}
	dev, err1 := read("/proc/net/dev")
	r4, err2 := read("/proc/net/route")
	r6, err3 := read("/proc/net/ipv6_route")
	if err1 != nil || err2 != nil || err3 != nil {
		return errors.New("network state cannot be read")
	}
	fds, err := openDescriptors()
	if err != nil {
		return errors.New("descriptors cannot be listed")
	}
	return checkIsolation(parentNS, own, dev, r4, r6, fds)
}

func openDescriptors() (map[int]string, error) {
	d, err := os.Open("/proc/self/fd")
	if err != nil {
		return nil, err
	}
	defer d.Close()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	fds := map[int]string{}
	for _, n := range names {
		fd, err := strconv.Atoi(n)
		if err != nil {
			return nil, err
		}
		if fd == int(d.Fd()) {
			continue // the directory listed here
		}
		target, err := os.Readlink("/proc/self/fd/" + n)
		if err != nil {
			return nil, err
		}
		fds[fd] = target
	}
	return fds, nil
}

const rtfReject = 0x0200

// checkIsolation is the pure decision of verifyIsolation.
func checkIsolation(parentNS, ownNS, netDev, route4, route6 string, fds map[int]string) error {
	if !strings.HasPrefix(parentNS, "net:[") || !strings.HasPrefix(ownNS, "net:[") {
		return errors.New("network namespace identity unknown")
	}
	if ownNS == parentNS {
		return errors.New("same network namespace as the test process")
	}
	lines := strings.Split(strings.TrimSpace(netDev), "\n")
	if len(lines) < 2 {
		return errors.New("interface list unreadable")
	}
	for _, l := range lines[2:] {
		name, _, ok := strings.Cut(l, ":")
		if !ok || strings.TrimSpace(name) != "lo" {
			return fmt.Errorf("network interface other than lo: %q", strings.TrimSpace(name))
		}
	}
	for _, l := range strings.Split(strings.TrimSpace(route4), "\n")[1:] {
		if strings.TrimSpace(l) != "" {
			return errors.New("IPv4 route present")
		}
	}
	for _, l := range strings.Split(strings.TrimSpace(route6), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		flags, err := strconv.ParseUint(f[len(f)-2], 16, 32)
		if len(f) != 10 || err != nil || f[9] != "lo" || flags&rtfReject == 0 {
			return errors.New("IPv6 route present")
		}
	}
	for fd, target := range fds {
		switch {
		case strings.HasPrefix(target, "socket:"):
			return fmt.Errorf("socket inherited on descriptor %d", fd)
		case fd <= 2:
		case target == "anon_inode:[eventpoll]", target == "anon_inode:[eventfd]", strings.HasPrefix(target, "pipe:"):
			// created by the Go runtime (netpoller) of this process
		case strings.HasPrefix(target, "/sys/fs/cgroup/") && strings.HasSuffix(target, "/cpu.max"):
			// kept open by the Go runtime for its cgroup-aware GOMAXPROCS
		default:
			return fmt.Errorf("unexpected descriptor %d (%s)", fd, target)
		}
	}
	return nil
}

// isolatedOptions describe one isolated helper run.
type isolatedOptions struct {
	payload string   // bridge, run-args, sentinel
	base    string   // synthetic runtime base directory (below the test's temp directory)
	env     []string // WHATSAPP_* variables only
	args    string   // run-args only
	stdout  *os.File // nil: a pipe (default); or /dev/null, a file, a PTY
	// extraFiles are inherited by the helper (descriptors 3…); only for
	// tests proving that the isolation check refuses them
	extraFiles []*os.File
}

type isolatedRun struct {
	code   int
	stdout string
	stderr string
	events []string
	lines  []map[string]any
}

// checkSynthetic accepts only WHATSAPP_* variables and paths below base,
// which must lie in the system temporary directory (t.TempDir()).
func checkSynthetic(base string, env []string) error {
	tmp := filepath.Clean(os.TempDir()) + string(filepath.Separator)
	if !filepath.IsAbs(base) || filepath.Clean(base) != base || !strings.HasPrefix(base+string(filepath.Separator), tmp) || base+string(filepath.Separator) == tmp {
		return errors.New("runtime base directory is not a synthetic temporary directory")
	}
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !strings.HasPrefix(k, "WHATSAPP_") {
			return fmt.Errorf("only WHATSAPP_* variables are passed (got %q)", k)
		}
		if strings.HasSuffix(k, "_DIR") || strings.HasSuffix(k, "_FILE") || strings.HasSuffix(k, "_DB") {
			if !strings.HasPrefix(filepath.Clean(v)+string(filepath.Separator), base+string(filepath.Separator)) {
				return fmt.Errorf("%s is outside the synthetic base directory", k)
			}
		}
	}
	return nil
}

// launchIsolated runs one helper in a new user and network namespace with a
// clean environment, stdout as a pipe unless set, a time limit and a check
// that the process ended. It never falls back to an unisolated start.
func launchIsolated(t *testing.T, o isolatedOptions) (isolatedRun, error) {
	t.Helper()
	if err := checkSynthetic(o.base, o.env); err != nil {
		return isolatedRun{}, err
	}
	parentNS, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return isolatedRun{}, errNoIsolation
	}
	if fi, err := os.Stat(unsharePath); err != nil || !fi.Mode().IsRegular() {
		return isolatedRun{}, errNoIsolation
	}
	ctx, cancel := context.WithTimeout(context.Background(), isolatedTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, unsharePath, "--user", "--map-root-user", "--net", "--",
		os.Args[0], "-test.run=^TestHelperProcess$", "-test.count=1")
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "WA_TEST_HELPER=isolated", "WA_TEST_PAYLOAD=" + o.payload,
		"WA_TEST_PARENT_NETNS=" + parentNS, "WA_TEST_ARGS=" + o.args}, o.env...)
	var stdout, stderr bytes.Buffer
	if o.stdout != nil {
		cmd.Stdout = o.stdout
	} else {
		cmd.Stdout = &stdout
	}
	cmd.Stderr = &stderr
	cmd.ExtraFiles = o.extraFiles
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("isolated helper exceeded %s and was killed", isolatedTimeout)
	}
	if cmd.ProcessState == nil || !cmd.ProcessState.Exited() {
		t.Fatalf("isolated helper did not end normally: %v", err)
	}
	res := isolatedRun{code: cmd.ProcessState.ExitCode(), stdout: stdout.String(), stderr: stderr.String()}
	if res.code == isolationFailedExit && strings.Contains(res.stderr, "ISOLATION-FAILED") {
		return res, errNoIsolation
	}
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		return res, err
	}
	sc := bufio.NewScanner(strings.NewReader(res.stderr))
	for sc.Scan() {
		var e map[string]any
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			res.lines = append(res.lines, e)
			if ev, ok := e["event"].(string); ok {
				res.events = append(res.events, ev)
			} else if ev, ok := e["msg"].(string); ok {
				res.events = append(res.events, ev)
			}
		} else if strings.TrimSpace(sc.Text()) != "" {
			res.events = append(res.events, "raw:"+sc.Text())
		}
	}
	return res, nil
}

// bridgeEnv is a synthetic configuration below base.
func bridgeEnv(t *testing.T, base string, extra ...string) []string {
	t.Helper()
	return append([]string{
		"WHATSAPP_BRIDGE_TOKEN=" + syntheticToken(t), "WHATSAPP_BRIDGE_HOST=127.0.0.1", "WHATSAPP_BRIDGE_PORT=18080",
		"WHATSAPP_STORE_DIR=" + filepath.Join(base, "store"), "WHATSAPP_MESSAGES_DIR=" + filepath.Join(base, "messages"),
		"WHATSAPP_MEDIA_DOWNLOAD_DIR=" + filepath.Join(base, "dl"), "WHATSAPP_MEDIA_UPLOAD_DIR=" + filepath.Join(base, "ul"),
		"WHATSAPP_LOG_FORMAT=json",
	}, extra...)
}

// runIsolatedBridge runs the real bridge; a missing isolation fails the test.
func runIsolatedBridge(t *testing.T, base string, stdout *os.File, extra ...string) isolatedRun {
	t.Helper()
	res, err := launchIsolated(t, isolatedOptions{payload: "bridge", base: base, env: bridgeEnv(t, base, extra...), stdout: stdout})
	if err != nil {
		t.Fatalf("bridge not started: %v", err)
	}
	return res
}

func indexOf(events []string, want string) int {
	for i, e := range events {
		if e == want {
			return i
		}
	}
	return -1
}

func TestCheckIsolation(t *testing.T) {
	dev := "Inter-|   Receive\n face |bytes\n    lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
	r4 := "Iface\tDestination\tGateway\n"
	r6 := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo\n"
	fds := map[int]string{0: "/dev/null", 1: "pipe:[1]", 2: "pipe:[2]", 3: "anon_inode:[eventpoll]", 4: "pipe:[3]",
		5: "/sys/fs/cgroup/init.scope/cpu.max"}
	if err := checkIsolation("net:[1]", "net:[2]", dev, r4, r6, fds); err != nil {
		t.Fatalf("isolated state refused: %v", err)
	}
	cases := map[string][6]any{
		"same namespace":    {"net:[1]", "net:[1]", dev, r4, r6, fds},
		"parent unknown":    {"", "net:[2]", dev, r4, r6, fds},
		"own unknown":       {"net:[1]", "", dev, r4, r6, fds},
		"eth0":              {"net:[1]", "net:[2]", dev + "  eth0: 0 0\n", r4, r6, fds},
		"tap0 only":         {"net:[1]", "net:[2]", "a\nb\n  tap0: 0\n", r4, r6, fds},
		"ipv4 default":      {"net:[1]", "net:[2]", dev, r4 + "eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n", r6, fds},
		"ipv4 local on lo":  {"net:[1]", "net:[2]", dev, r4 + "lo\t0000007F\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0\n", r6, fds},
		"ipv6 default":      {"net:[1]", "net:[2]", dev, r4, "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00450003     eth0\n", fds},
		"ipv6 route on lo":  {"net:[1]", "net:[2]", dev, r4, "00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000001 00000000 80200001       lo\n", fds},
		"ipv6 malformed":    {"net:[1]", "net:[2]", dev, r4, "garbage lo\n", fds},
		"inherited socket":  {"net:[1]", "net:[2]", dev, r4, r6, map[int]string{0: "/dev/null", 1: "pipe:[1]", 2: "pipe:[2]", 5: "socket:[9]"}},
		"stdout socket":     {"net:[1]", "net:[2]", dev, r4, r6, map[int]string{0: "/dev/null", 1: "socket:[9]", 2: "pipe:[2]"}},
		"inherited file":    {"net:[1]", "net:[2]", dev, r4, r6, map[int]string{0: "/dev/null", 1: "pipe:[1]", 2: "pipe:[2]", 7: "/home/x/store/whatsapp.db"}},
		"other cgroup file": {"net:[1]", "net:[2]", dev, r4, r6, map[int]string{0: "/dev/null", 1: "pipe:[1]", 2: "pipe:[2]", 3: "/sys/fs/cgroup/x/cgroup.procs"}},
		"device descriptor": {"net:[1]", "net:[2]", dev, r4, r6, map[int]string{0: "/dev/null", 1: "pipe:[1]", 2: "pipe:[2]", 3: "/dev/net/tun"}},
	}
	for name, c := range cases {
		if err := checkIsolation(c[0].(string), c[1].(string), c[2].(string), c[3].(string), c[4].(string), c[5].(map[int]string)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestIsolatedHarnessRunsOnlyIsolated(t *testing.T) {
	res, err := launchIsolated(t, isolatedOptions{payload: "sentinel", base: t.TempDir()})
	if err != nil || res.code != 0 || strings.TrimSpace(res.stdout) != "SENTINEL-RAN" {
		t.Fatalf("isolated sentinel: %v, exit %d, stdout %q, stderr %q", err, res.code, res.stdout, res.stderr)
	}
}

// The guard inside the helper refuses every start that is not isolated,
// independently of the launcher. Only a harmless sentinel payload is used.
func TestIsolationGuardRefusesUnisolatedStarts(t *testing.T) {
	parentNS, _ := os.Readlink("/proc/self/ns/net")
	helper := []string{os.Args[0], "-test.run=^TestHelperProcess$", "-test.count=1"}
	for name, argv := range map[string][]string{
		"no namespace":                helper,
		"user namespace, shared net":  append([]string{unsharePath, "--user", "--map-root-user", "--"}, helper...),
		"net namespace, no parent id": append([]string{unsharePath, "--user", "--map-root-user", "--net", "--"}, helper...),
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(argv[0], argv[1:]...)
			parent := "WA_TEST_PARENT_NETNS=" + parentNS
			if name == "net namespace, no parent id" {
				parent = "WA_TEST_PARENT_NETNS="
			}
			cmd.Env = []string{"PATH=/usr/bin:/bin", "WA_TEST_HELPER=isolated", "WA_TEST_PAYLOAD=sentinel", parent}
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != isolationFailedExit || strings.Contains(stdout.String(), "SENTINEL-RAN") {
				t.Fatalf("unisolated start not refused: %v, stdout %q", err, stdout.String())
			}
		})
	}
}

// probeNetwork tries outbound connections (never the bridge); every attempt
// must fail inside the isolated namespace.
func probeNetwork() {
	for _, target := range []string{"1.1.1.1:443", "8.8.8.8:53", "[2606:4700:4700::1111]:443", "10.255.255.254:53"} {
		c, err := net.DialTimeout("tcp", target, 2*time.Second)
		if err == nil {
			c.Close()
			fmt.Println("CONNECTED " + target)
		} else {
			fmt.Println("refused " + target)
		}
	}
	if _, err := net.LookupHost("example.com"); err == nil {
		fmt.Println("RESOLVED example.com")
	} else {
		fmt.Println("refused dns")
	}
}

// Practical proof: from the isolated namespace no outbound connection and no
// name resolution succeed.
func TestIsolatedNamespaceHasNoNetwork(t *testing.T) {
	res, err := launchIsolated(t, isolatedOptions{payload: "probe-net", base: t.TempDir()})
	if err != nil || res.code != 0 {
		t.Fatalf("probe: %v exit %d %q", err, res.code, res.stderr)
	}
	if strings.Contains(res.stdout, "CONNECTED") || strings.Contains(res.stdout, "RESOLVED") || strings.Count(res.stdout, "refused") != 5 {
		t.Fatalf("network reachable from the isolated namespace: %q", res.stdout)
	}
}

// End to end: a helper whose own isolation check fails (here: an inherited
// socket) never runs its payload, and launchIsolated reports errNoIsolation.
func TestHarnessReportsFailedIsolationCheck(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	f, err := l.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	res, err := launchIsolated(t, isolatedOptions{payload: "sentinel", base: t.TempDir(), extraFiles: []*os.File{f}})
	if !errors.Is(err, errNoIsolation) || res.code != isolationFailedExit || strings.Contains(res.stdout, "SENTINEL-RAN") ||
		!strings.Contains(res.stderr, "socket inherited") {
		t.Fatalf("failed isolation check not reported: %v, exit %d, %q %q", err, res.code, res.stdout, res.stderr)
	}
}

func TestHarnessFailsClosed(t *testing.T) {
	old := unsharePath
	defer func() { unsharePath = old }()
	unsharePath = filepath.Join(t.TempDir(), "no-unshare")
	if res, err := launchIsolated(t, isolatedOptions{payload: "sentinel", base: t.TempDir()}); !errors.Is(err, errNoIsolation) || res.stdout != "" {
		t.Fatalf("missing unshare: %v %q", err, res.stdout)
	}
	unsharePath = old
	base := t.TempDir()
	for name, o := range map[string]isolatedOptions{
		"base outside temp":      {payload: "sentinel", base: "/home"},
		"relative base":          {payload: "sentinel", base: "store"},
		"temp root itself":       {payload: "sentinel", base: filepath.Clean(os.TempDir())},
		"foreign variable":       {payload: "sentinel", base: base, env: []string{"HOME=/home"}},
		"store outside base":     {payload: "sentinel", base: base, env: []string{"WHATSAPP_STORE_DIR=/home/x/store"}},
		"token file outside":     {payload: "sentinel", base: base, env: []string{"WHATSAPP_BRIDGE_TOKEN_FILE=/home/x/token"}},
		"messages db outside":    {payload: "sentinel", base: base, env: []string{"WHATSAPP_MESSAGES_DB=/home/x/m.db"}},
		"prefix sibling of base": {payload: "sentinel", base: base, env: []string{"WHATSAPP_STORE_DIR=" + base + "-other"}},
	} {
		if res, err := launchIsolated(t, o); err == nil || res.stdout != "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Every call of run or runBridge in a test file must be the guarded payload
// of isolatedHelper (see the file comment).
func TestBridgeStartsOnlyThroughIsolatedHelper(t *testing.T) {
	files, err := filepath.Glob("*_test.go")
	if err != nil || len(files) == 0 {
		t.Fatal("test files not found")
	}
	call := regexp.MustCompile(`(^|[^\w.])(run|runBridge)\(`)
	binary := regexp.MustCompile(`exec\.Command(Context)?\([^)]*whatsapp-client`)
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(data)
		if f == "bridge_harness_linux_test.go" {
			start := strings.Index(src, "func isolatedHelper() int {")
			end := start + strings.Index(src[start:], "\n}\n")
			body := src[start:end]
			if start < 0 || !strings.HasPrefix(strings.TrimSpace(body[len("func isolatedHelper() int {"):]), "if err := verifyIsolation(") {
				t.Fatal("isolatedHelper must verify the isolation first")
			}
			src = src[:start] + src[end:]
		}
		for _, line := range strings.Split(src, "\n") {
			code, _, _ := strings.Cut(line, "//")
			if call.MatchString(code) && !strings.Contains(code, "t.Run(") {
				t.Errorf("%s: bridge start outside the isolated helper: %s", f, strings.TrimSpace(line))
			}
			if binary.MatchString(code) {
				t.Errorf("%s: starts the bridge binary: %s", f, strings.TrimSpace(line))
			}
		}
	}
}

// helperCmd starts a helper that never runs the bridge (lock, rlimit,
// healthcheck helpers); the environment is not inherited.
func helperCmd(mode string, env ...string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$", "-test.count=1")
	cmd.Env = append([]string{"WA_TEST_HELPER=" + mode, "PATH=/usr/bin:/bin"}, env...)
	return cmd
}

func syntheticToken(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}
