package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeBridge serves the real authenticated route table with a lifecycle and
// nil client, store and media (no session or database behind it).
func fakeBridge(t *testing.T, l *lifecycle) (host string, port int, token string) {
	t.Helper()
	h, token := newHealthAPI(t, l)
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	addr := ts.Listener.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, token
}

// healthEnv points every runtime directory at paths that do not exist, so
// the tests can prove that the healthcheck creates none of them.
func healthEnv(t *testing.T, host string, port int, token string) (map[string]string, []string) {
	t.Helper()
	base := filepath.Join(t.TempDir(), "absent")
	dirs := []string{filepath.Join(base, "session"), filepath.Join(base, "messages"), filepath.Join(base, "up"), filepath.Join(base, "down")}
	return map[string]string{
		envBridgeHost: host, envBridgePort: strconv.Itoa(port), envBridgeToken: token,
		envStoreDir: dirs[0], envMessagesDir: dirs[1], envMediaUploadDir: dirs[2], envMediaDownloadDir: dirs[3],
	}, append(dirs, base)
}

func runHC(t *testing.T, env map[string]string, args ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	code := runHealthcheck(args, envMap(env), &out)
	if tok := env[envBridgeToken]; tok != "" && strings.Contains(out.String(), tok) {
		t.Fatal("healthcheck output contains the token")
	}
	return code, out.String()
}

func TestHealthcheckReady(t *testing.T) {
	l, _ := newTestLifecycle()
	l.RESTListening()
	l.Connected(true)
	host, port, token := fakeBridge(t, l)
	env, dirs := healthEnv(t, host, port, token)
	code, out := runHC(t, env)
	if code != 0 || !strings.Contains(out, "healthcheck: ready") {
		t.Fatalf("exit %d: %s", code, out)
	}
	for _, d := range dirs {
		if _, err := os.Lstat(d); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("healthcheck created a runtime directory (%v)", err)
		}
	}
}

func TestHealthcheckWithTokenFile(t *testing.T) {
	l, _ := newTestLifecycle()
	l.RESTListening()
	l.Connected(true)
	host, port, token := fakeBridge(t, l)
	env, _ := healthEnv(t, host, port, "")
	delete(env, envBridgeToken)
	path := filepath.Join(t.TempDir(), "bridge_token")
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env[envBridgeTokenFile] = path
	if code, out := runHC(t, env); code != 0 || strings.Contains(out, token) || strings.Contains(out, path) {
		t.Fatalf("exit %d: %s", code, out)
	}
	os.Chmod(path, 0o644)
	if code, out := runHC(t, env); code != 1 || !strings.Contains(out, "configuration error") || strings.Contains(out, path) {
		t.Fatalf("insecure token file: exit %d: %s", code, out)
	}
}

func TestHealthcheckNotReadyStates(t *testing.T) {
	for name, setup := range map[string]func(*lifecycle){
		"connecting":   func(l *lifecycle) { l.RESTListening() },
		"pairing":      func(l *lifecycle) { l.RESTListening(); l.Pairing() },
		"disconnected": func(l *lifecycle) { l.RESTListening(); l.Connected(true); l.Disconnected() },
		"degraded":     func(l *lifecycle) { l.RESTListening(); l.Connected(true); l.KeepAliveTimeout() },
		"logged_out":   func(l *lifecycle) { l.RESTListening(); l.Connected(true); l.LoggedOut() },
		"stopping":     func(l *lifecycle) { l.RESTListening(); l.Connected(true); l.Stopping() },
	} {
		t.Run(name, func(t *testing.T) {
			l, _ := newTestLifecycle()
			setup(l)
			host, port, token := fakeBridge(t, l)
			env, _ := healthEnv(t, host, port, token)
			code, out := runHC(t, env)
			if code != 1 || !strings.Contains(out, "not ready") || !strings.Contains(out, "whatsapp="+name) {
				t.Fatalf("exit %d: %s", code, out)
			}
		})
	}
}

func TestHealthcheckUnauthorized(t *testing.T) {
	l, _ := newTestLifecycle()
	l.RESTListening()
	l.Connected(true)
	host, port, _ := fakeBridge(t, l)
	env, _ := healthEnv(t, host, port, newTestToken(t))
	if code, out := runHC(t, env); code != 1 || !strings.Contains(out, "unauthorized") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestHealthcheckConnectionFailed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	env, _ := healthEnv(t, "127.0.0.1", port, newTestToken(t))
	if code, out := runHC(t, env); code != 1 || !strings.Contains(out, "connection_failed") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestHealthcheckConfigurationAndUsageErrors(t *testing.T) {
	env, _ := healthEnv(t, "127.0.0.1", 1, "")
	delete(env, envBridgeToken)
	if code, out := runHC(t, env); code != 1 || !strings.Contains(out, "configuration error") || !strings.Contains(out, envBridgeToken) {
		t.Fatalf("missing token: exit %d: %s", code, out)
	}
	token := newTestToken(t)
	env2, _ := healthEnv(t, "127.0.0.1", 1, token)
	if code, out := runHC(t, env2, "--url", "http://192.0.2.1/"); code != 1 || !strings.Contains(out, "usage") {
		t.Fatalf("arguments accepted: exit %d: %s", code, out)
	}
	if code := run([]string{"no-such-command"}); code != 2 {
		t.Fatalf("unknown subcommand: exit %d", code)
	}
}

// stubBridge answers every request with the given handler and counts them.
func stubBridge(t *testing.T, h http.HandlerFunc) (string, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.Add(1); h(w, r) }))
	t.Cleanup(ts.Close)
	return ts.Listener.Addr().String(), &n
}

func jsonReply(code int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		w.Write([]byte(body))
	}
}

const readyBody = `{"live":true,"rest":true,"whatsapp":"connected","ready":true,"policy_version":2}`

func TestCheckHealthRejectsInvalidResponses(t *testing.T) {
	token := newTestToken(t)
	cases := map[string]struct {
		h    http.HandlerFunc
		want error
	}{
		"not json":      {jsonReply(200, "ready"), errHealthBody},
		"empty body":    {jsonReply(200, ""), errHealthBody},
		"missing field": {jsonReply(200, `{"live":true,"rest":true,"whatsapp":"connected","ready":true}`), errHealthBody},
		"unknown field": {jsonReply(200, strings.TrimSuffix(readyBody, "}")+`,"extra":1}`), errHealthBody},
		"null field":    {jsonReply(200, `{"live":true,"rest":true,"whatsapp":null,"ready":true,"policy_version":2}`), errHealthBody},
		"unknown state": {jsonReply(200, strings.Replace(readyBody, "connected", "online", 1)), errHealthBody},
		"trailing data": {jsonReply(200, readyBody+readyBody), errHealthBody},
		"wrong content type": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.Write([]byte(readyBody))
		}, errHealthBody},
		"200 but not ready":    {jsonReply(200, strings.Replace(readyBody, `"ready":true`, `"ready":false`, 1)), errHealthInconsistent},
		"503 but ready":        {jsonReply(503, readyBody), errHealthInconsistent},
		"ready but connecting": {jsonReply(200, strings.Replace(readyBody, "connected", "connecting", 1)), errHealthInconsistent},
		"ready without rest":   {jsonReply(200, strings.Replace(readyBody, `"rest":true`, `"rest":false`, 1)), errHealthInconsistent},
		"not live":             {jsonReply(200, strings.Replace(readyBody, `"live":true`, `"live":false`, 1)), errHealthInconsistent},
		"policy version":       {jsonReply(200, strings.Replace(readyBody, `"policy_version":2`, `"policy_version":1`, 1)), errHealthInconsistent},
		"other status":         {jsonReply(500, readyBody), errHealthStatus},
		"204":                  {func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }, errHealthStatus},
		"too large":            {jsonReply(200, readyBody+strings.Repeat(" ", maxHealthResponseBytes)), errHealthTooLarge},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			addr, _ := stubBridge(t, c.h)
			if _, err := checkHealth(context.Background(), addr, token); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	addr, _ := stubBridge(t, jsonReply(200, readyBody))
	if s, err := checkHealth(context.Background(), addr, token); err != nil || !s.Ready {
		t.Fatalf("valid response rejected: %v", err)
	}
}

func TestCheckHealthDoesNotFollowRedirects(t *testing.T) {
	token := newTestToken(t)
	targetAddr, targetHits := stubBridge(t, jsonReply(200, readyBody))
	addr, _ := stubBridge(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+targetAddr+"/api/health", http.StatusFound)
	})
	if _, err := checkHealth(context.Background(), addr, token); !errors.Is(err, errHealthStatus) {
		t.Fatalf("redirect: %v", err)
	}
	if targetHits.Load() != 0 {
		t.Fatal("redirect was followed; the token reached another server")
	}
}

func TestCheckHealthTimeout(t *testing.T) {
	release := make(chan struct{})
	addr, _ := stubBridge(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := checkHealth(ctx, addr, newTestToken(t))
	if err == nil || healthErrorCategory(err) != "timeout" || time.Since(start) > 2*time.Second {
		t.Fatalf("got %v (%s) after %v", err, healthErrorCategory(err), time.Since(start))
	}
	if healthcheckTimeout > 5*time.Second {
		t.Fatalf("healthcheck timeout too long: %v", healthcheckTimeout)
	}
}

func TestCheckHealthSendsOnlyTheBearerHeader(t *testing.T) {
	token := newTestToken(t)
	var got *http.Request
	addr, _ := stubBridge(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Clone(context.Background())
		jsonReply(200, readyBody)(w, r)
	})
	t.Setenv("HTTP_PROXY", "http://192.0.2.1:3128")
	t.Setenv("http_proxy", "http://192.0.2.1:3128")
	if _, err := checkHealth(context.Background(), addr, token); err != nil {
		t.Fatal(err)
	}
	if got.Method != http.MethodGet || got.URL.Path != "/api/health" || got.URL.RawQuery != "" ||
		got.Header.Get("Authorization") != "Bearer "+token || got.Header.Get(requestIDHeader) != "" {
		t.Fatalf("unexpected request %s %s %v", got.Method, got.URL, got.Header)
	}
}

func TestHealthTarget(t *testing.T) {
	local := net.ParseIP("10.89.0.5")
	hn := healthNet{
		lookupIP: func(_ context.Context, host string) ([]net.IP, error) {
			switch host {
			case "bridge":
				return []net.IP{local}, nil
			case "elsewhere":
				return []net.IP{net.ParseIP("192.0.2.10")}, nil
			case "loop":
				return []net.IP{net.ParseIP("127.0.0.1")}, nil
			}
			return nil, errors.New("no such host")
		},
		localAddrs: func() ([]net.IP, error) { return []net.IP{net.ParseIP("127.0.0.1"), local}, nil },
	}
	valid := map[string]string{
		"127.0.0.1": "127.0.0.1:8080", "::1": "[::1]:8080", "localhost": "127.0.0.1:8080", "LOCALHOST": "127.0.0.1:8080",
		"127.0.0.2": "127.0.0.2:8080", "0.0.0.0": "127.0.0.1:8080", "::": "[::1]:8080",
		"10.89.0.5": "10.89.0.5:8080", "bridge": "10.89.0.5:8080", "loop": "127.0.0.1:8080",
	}
	for host, want := range valid {
		if got, err := healthTarget(context.Background(), host, 8080, hn); err != nil || got != want {
			t.Errorf("%s: got %q, %v; want %q", host, got, err, want)
		}
	}
	for _, host := range []string{"192.0.2.10", "10.89.0.6", "elsewhere", "unknown", "2001:db8::1"} {
		if got, err := healthTarget(context.Background(), host, 8080, hn); !errors.Is(err, errHealthTarget) {
			t.Errorf("%s accepted as %q", host, got)
		}
	}
	failing := healthNet{lookupIP: hn.lookupIP, localAddrs: func() ([]net.IP, error) { return nil, errors.New("x") }}
	if _, err := healthTarget(context.Background(), "10.89.0.5", 8080, failing); !errors.Is(err, errHealthTarget) {
		t.Error("unknown local addresses must fail closed")
	}
}

func TestHealthcheckRejectsNonLocalBindHost(t *testing.T) {
	env, _ := healthEnv(t, "192.0.2.10", 8080, newTestToken(t))
	if code, out := runHC(t, env); code != 1 || !strings.Contains(out, "invalid_target") {
		t.Fatalf("exit %d: %s", code, out)
	}
}
