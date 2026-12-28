//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// Real RLIMIT_NOFILE changes happen only in these helper processes; the test
// process itself keeps its limits (TestMain verifies this).

// rlimitHelper (helper process): report the limits seen at the start of the
// test function, optionally lower them first (WA_TEST_PRE=soft/hard), apply
// WA_TEST_LIMIT and report the effective limits of this process and of a
// child process.
func rlimitHelper() {
	res := map[string]any{"at_start": nofileNow()}
	if pre := os.Getenv("WA_TEST_PRE"); pre != "" {
		var s, h uint64
		fmt.Sscanf(pre, "%d/%d", &s, &h)
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: s, Max: h}); err != nil {
			os.Exit(20)
		}
	}
	limit, _ := strconv.ParseUint(os.Getenv("WA_TEST_LIMIT"), 10, 64)
	if s, h, err := applyOpenFilesLimit(limit); err != nil {
		res["error"] = err.Error()
	} else {
		res["soft"], res["hard"] = s, h
	}
	if out, err := exec.Command("/bin/cat", "/proc/self/limits").Output(); err == nil {
		res["child"] = nofileLine(string(out))
	}
	json.NewEncoder(os.Stdout).Encode(res)
	os.Exit(0)
}

// rlimitExecHelper sets the limits WA_TEST_INHERIT=soft/hard and replaces
// itself with an rlimit helper, which therefore inherits exactly these
// limits from its parent (deterministic, no shell).
func rlimitExecHelper() {
	var s, h uint64
	if n, _ := fmt.Sscanf(os.Getenv("WA_TEST_INHERIT"), "%d/%d", &s, &h); n != 2 {
		os.Exit(21)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: s, Max: h}); err != nil {
		os.Exit(22)
	}
	env := []string{"WA_TEST_HELPER=rlimit", "PATH=/usr/bin:/bin", "WA_TEST_LIMIT=" + os.Getenv("WA_TEST_LIMIT")}
	syscall.Exec(os.Args[0], []string{os.Args[0], "-test.run=^TestHelperProcess$", "-test.count=1"}, env)
	os.Exit(23)
}

// healthcheckHelper runs runHealthcheck (no bridge listens: unhealthy) and
// reports the real limits afterwards.
func healthcheckHelper() {
	env := map[string]string{"WHATSAPP_BRIDGE_TOKEN": os.Getenv("WA_TEST_TOKEN"), "WHATSAPP_BRIDGE_PORT": os.Getenv("WA_TEST_PORT"),
		"WHATSAPP_MAX_OPEN_FILES": os.Getenv("WA_TEST_LIMIT"), "WHATSAPP_STORE_DIR": os.Getenv("WA_TEST_STORE")}
	var out bytes.Buffer
	code := runHealthcheck(nil, func(k string) string { return env[k] }, &out)
	json.NewEncoder(os.Stdout).Encode(map[string]any{"code": code, "limits": nofileNow()})
	os.Exit(0)
}

func nofileNow() string {
	data, err := os.ReadFile("/proc/self/limits")
	if err != nil {
		return ""
	}
	return nofileLine(string(data))
}

func nofileLine(limits string) string {
	for _, l := range strings.Split(limits, "\n") {
		if strings.HasPrefix(l, "Max open files") {
			f := strings.Fields(l)
			return f[3] + "/" + f[4]
		}
	}
	return ""
}

func runJSONHelper(t *testing.T, cmd *exec.Cmd) map[string]any {
	t.Helper()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("helper: %v", err)
	}
	var res map[string]any
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatal(err)
	}
	return res
}

func TestOpenFilesLimitInSubprocesses(t *testing.T) {
	var cur syscall.Rlimit
	syscall.Getrlimit(syscall.RLIMIT_NOFILE, &cur)
	if cur.Max < 4096 {
		t.Fatalf("hard limit of the test process is %d; the test needs at least 4096", cur.Max)
	}
	before := nofileNow()
	for _, c := range []struct {
		name, pre, limit, want string
	}{
		{"default lowers the inherited limit", "", "1024", "1024/1024"},
		{"explicit value", "", "300", "300/300"},
		{"lower soft limit kept", "512/4096", "1024", "512/1024"},
		{"lower hard limit kept", "300/600", "1024", "300/600"},
		{"never raised", "1024/1024", "65536", "1024/1024"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := runJSONHelper(t, helperCmd("rlimit", "WA_TEST_PRE="+c.pre, "WA_TEST_LIMIT="+c.limit))
			if res["error"] != nil {
				t.Fatalf("error: %v", res["error"])
			}
			got := fmt.Sprintf("%v/%v", res["soft"], res["hard"])
			if got != c.want || res["child"] != c.want {
				t.Fatalf("process %s, child %v, want %s", got, res["child"], c.want)
			}
		})
	}
	if nofileNow() != before {
		t.Fatal("the test process's own limit changed")
	}
}

// Go runtime behaviour (syscall package init, Go 1.26): before main, the
// runtime raises the soft RLIMIT_NOFILE to hard-1 whenever it is lower. The
// bridge therefore cannot see a lower soft limit it inherited. Three values
// are distinguished: inherited from the parent (300/4096), observed when main
// code runs (4095/4096), set by the application (1024/1024). An inherited
// soft limit below the configured value is not preserved; the result never
// exceeds the configured value or the inherited hard limit.
func TestGoRuntimeRaisesInheritedSoftLimitBeforeMain(t *testing.T) {
	res := runJSONHelper(t, helperCmd("rlimit-exec", "WA_TEST_INHERIT=300/4096", "WA_TEST_LIMIT=1024"))
	if res["at_start"] != "4095/4096" {
		t.Fatalf("observed at start: %v (documented: soft raised to hard-1 before main)", res["at_start"])
	}
	if got := fmt.Sprintf("%v/%v", res["soft"], res["hard"]); got != "1024/1024" || res["child"] != "1024/1024" {
		t.Fatalf("applied %s, child %v", got, res["child"])
	}
	// Inherited hard limit below the configured value: kept
	res = runJSONHelper(t, helperCmd("rlimit-exec", "WA_TEST_INHERIT=300/600", "WA_TEST_LIMIT=1024"))
	if res["at_start"] != "599/600" || fmt.Sprintf("%v/%v", res["soft"], res["hard"]) != "599/600" {
		t.Fatalf("lower inherited hard limit: start %v, applied %v/%v", res["at_start"], res["soft"], res["hard"])
	}
}

func TestHealthcheckAppliesOpenFilesLimit(t *testing.T) {
	res := runJSONHelper(t, helperCmd("healthcheck", "WA_TEST_TOKEN="+syntheticToken(t), "WA_TEST_PORT="+freePort(t),
		"WA_TEST_LIMIT=512", "WA_TEST_STORE="+t.TempDir()+"/store"))
	if res["limits"] != "512/512" || res["code"] != float64(healthExitUnhealthy) {
		t.Fatalf("healthcheck helper: %v", res)
	}
}

func TestBridgeOpenFilesLimit(t *testing.T) {
	res := runIsolatedBridge(t, t.TempDir(), nil, "WHATSAPP_MAX_OPEN_FILES=unlimited")
	if res.code != 2 || !strings.Contains(res.stderr, envMaxOpenFiles) || indexOf(res.events, "session_lock_acquired") >= 0 {
		t.Fatalf("invalid value: exit %d %v", res.code, res.events)
	}
	res = runIsolatedBridge(t, t.TempDir(), nil, "WHATSAPP_MAX_OPEN_FILES=300")
	for _, l := range res.lines {
		if l["event"] == "open_files_limit" || l["msg"] == "open_files_limit" {
			if fmt.Sprint(l["soft"], "/", l["hard"]) != "300/300" {
				t.Fatalf("logged limit %v/%v", l["soft"], l["hard"])
			}
			if indexOf(res.events, "pairing_requires_terminal") < 0 || indexOf(res.events, "pairing_started") >= 0 {
				t.Fatalf("unexpected events %v", res.events)
			}
			return
		}
	}
	t.Fatalf("no open_files_limit event: %v", res.events)
}
