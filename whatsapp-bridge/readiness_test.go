package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeSessionFlags stands in for whatsmeow's IsConnected / IsLoggedIn.
type fakeSessionFlags struct{ connected, loggedIn atomic.Bool }

func (f *fakeSessionFlags) get() (bool, bool) { return f.connected.Load(), f.loggedIn.Load() }

func newTestLifecycle() (*lifecycle, *fakeSessionFlags) {
	flags := &fakeSessionFlags{}
	flags.connected.Store(true)
	flags.loggedIn.Store(true)
	return newLifecycle(flags.get), flags
}

func assertStatus(t *testing.T, l *lifecycle, rest bool, state whatsappState, ready bool) {
	t.Helper()
	s := l.Status()
	want := healthStatus{Live: true, REST: rest, WhatsApp: state, Ready: ready, PolicyVersion: policySemanticsVersion}
	if s != want {
		t.Fatalf("status = %+v, want %+v", s, want)
	}
}

// --- lifecycle state machine ------------------------------------------------------

func TestLifecycleInitialState(t *testing.T) {
	l, _ := newTestLifecycle()
	assertStatus(t, l, false, waConnecting, false)
}

func TestLifecycleRESTWithoutLoginIsNotReady(t *testing.T) {
	l, _ := newTestLifecycle()
	l.RESTListening()
	assertStatus(t, l, true, waConnecting, false)
}

// An open socket alone (IsConnected true, even IsLoggedIn true from an
// earlier connection) must not make the bridge ready without the Connected event.
func TestLifecycleSocketWithoutConfirmedLoginIsNotReady(t *testing.T) {
	l, flags := newTestLifecycle()
	l.RESTListening()
	flags.connected.Store(true)
	flags.loggedIn.Store(true)
	assertStatus(t, l, true, waConnecting, false)

	// Connected event, but the client reports no login: connecting, not ready
	l.Connected(true)
	flags.loggedIn.Store(false)
	assertStatus(t, l, true, waConnecting, false)
}

func TestLifecycleConfirmedLoginIsReady(t *testing.T) {
	l, _ := newTestLifecycle()
	l.Connected(true)
	assertStatus(t, l, false, waConnected, false) // REST not yet listening
	l.RESTListening()
	assertStatus(t, l, true, waConnected, true)
}

func TestLifecycleDisconnectAndReconnect(t *testing.T) {
	l, flags := newTestLifecycle()
	l.RESTListening()
	l.Connected(true)
	assertStatus(t, l, true, waConnected, true)

	l.Disconnected()
	assertStatus(t, l, true, waDisconnected, false)

	l.Connected(true)
	assertStatus(t, l, true, waConnected, true)

	// The socket drops without any event: never reported as connected
	flags.connected.Store(false)
	assertStatus(t, l, true, waDisconnected, false)
}

func TestLifecycleStaleConnectedEventIgnored(t *testing.T) {
	l, _ := newTestLifecycle()
	l.RESTListening()
	l.Connected(true)
	l.Disconnected()
	l.Connected(false) // emitted for a socket that is already gone
	assertStatus(t, l, true, waDisconnected, false)
}

func TestLifecycleLogoutIsFinal(t *testing.T) {
	l, _ := newTestLifecycle()
	l.RESTListening()
	l.Connected(true)
	l.LoggedOut()
	assertStatus(t, l, true, waLoggedOut, false)
	for _, ev := range []func(){func() { l.Connected(true) }, l.Disconnected, l.KeepAliveRestored, l.PairingFinished, l.Pairing} {
		ev()
		assertStatus(t, l, true, waLoggedOut, false)
	}
	l.Stopping()
	assertStatus(t, l, false, waStopping, false)
}

func TestLifecycleShutdownIsFinal(t *testing.T) {
	l, _ := newTestLifecycle()
	l.RESTListening()
	l.Connected(true)
	l.Stopping()
	assertStatus(t, l, false, waStopping, false)
	for _, ev := range []func(){func() { l.Connected(true) }, l.RESTListening, l.Disconnected, l.LoggedOut, l.KeepAliveRestored, l.Pairing} {
		ev()
		assertStatus(t, l, false, waStopping, false)
	}
}

func TestLifecycleKeepAlive(t *testing.T) {
	l, _ := newTestLifecycle()
	l.RESTListening()
	l.KeepAliveRestored() // not degraded: no effect
	assertStatus(t, l, true, waConnecting, false)
	l.Connected(true)
	l.KeepAliveTimeout()
	assertStatus(t, l, true, waDegraded, false)
	l.KeepAliveRestored()
	assertStatus(t, l, true, waConnected, true)

	l.KeepAliveTimeout()
	l.Disconnected()
	l.KeepAliveRestored() // late event of the old connection
	assertStatus(t, l, true, waDisconnected, false)
}

func TestLifecyclePairing(t *testing.T) {
	l, _ := newTestLifecycle()
	l.RESTListening()
	l.Pairing()
	assertStatus(t, l, true, waPairing, false)
	l.PairingFinished()
	assertStatus(t, l, true, waConnecting, false)
	l.Connected(true)
	assertStatus(t, l, true, waConnected, true)

	// Connected may arrive before startSession returns: PairingFinished keeps it
	l2, _ := newTestLifecycle()
	l2.Pairing()
	l2.Connected(true)
	l2.PairingFinished()
	assertStatus(t, l2, false, waConnected, false)
	l2.Pairing() // pairing is only entered from the initial state
	assertStatus(t, l2, false, waConnected, false)
}

func TestLifecycleWaitConnected(t *testing.T) {
	l, _ := newTestLifecycle()
	l.RESTListening() // REST alone does not end the wait
	done := make(chan error, 1)
	go func() { done <- l.WaitConnected(context.Background(), 5*time.Second) }()
	select {
	case err := <-done:
		t.Fatalf("wait ended before login: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	l.Connected(true)
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	cases := map[string]struct {
		event func(*lifecycle)
		want  error
	}{
		"logged out": {(*lifecycle).LoggedOut, errWhatsAppLoggedOut},
		"stopping":   {(*lifecycle).Stopping, context.Canceled},
	}
	for name, c := range cases {
		l, _ := newTestLifecycle()
		go func() { time.Sleep(20 * time.Millisecond); c.event(l) }()
		if err := l.WaitConnected(context.Background(), 5*time.Second); !errors.Is(err, c.want) {
			t.Fatalf("%s: got %v, want %v", name, err, c.want)
		}
	}

	start := time.Now()
	if err := (newLifecycle(nil)).WaitConnected(context.Background(), 50*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("deadline: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := newLifecycle(nil).WaitConnected(ctx, time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	if errorCategory(errWhatsAppLoggedOut) != "logged_out" {
		t.Fatal("logout must have its own error category")
	}
}

// Run with -race: concurrent events and status reads, then a shutdown that
// late Connected events cannot undo.
func TestLifecycleConcurrentTransitions(t *testing.T) {
	captureLogs(t, slog.LevelError, true)
	l, flags := newTestLifecycle()
	l.RESTListening()
	var wg sync.WaitGroup
	stop := make(chan struct{})
	events := []func(){
		func() { l.Connected(true) }, l.Disconnected, l.KeepAliveTimeout, l.KeepAliveRestored,
		func() { flags.connected.Store(!flags.connected.Load()) },
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				events[(i+n)%len(events)]()
				if s := l.Status(); s.Ready != (s.REST && s.WhatsApp == waConnected) {
					t.Errorf("inconsistent status %+v", s)
					return
				}
			}
		}(i)
	}
	time.Sleep(100 * time.Millisecond)
	l.Stopping()
	// Late events after the shutdown started
	var late sync.WaitGroup
	for i := 0; i < 8; i++ {
		late.Add(1)
		go func() {
			defer late.Done()
			for n := 0; n < 200; n++ {
				l.Connected(true)
				l.KeepAliveRestored()
				l.RESTListening()
				if l.Status().Ready {
					t.Error("ready after shutdown started")
					return
				}
			}
		}()
	}
	late.Wait()
	close(stop)
	wg.Wait()
	flags.connected.Store(true)
	assertStatus(t, l, false, waStopping, false)
}

func TestLifecycleLogsReadinessTransitions(t *testing.T) {
	buf := captureLogs(t, slog.LevelDebug, true)
	l, _ := newTestLifecycle()
	l.RESTListening()
	l.Pairing()
	l.PairingFinished()
	if strings.Contains(buf.String(), "bridge_ready") {
		t.Fatal("bridge_ready logged before the login was confirmed")
	}
	l.Connected(true)
	l.Connected(true) // duplicate: no second entry
	l.Disconnected()
	l.Connected(true)
	l.Stopping()

	var got []string
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var e map[string]interface{}
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		switch e["event"] {
		case "bridge_ready":
			got = append(got, "ready first="+strings.ToLower(jsonString(e["first"])))
		case "bridge_not_ready":
			got = append(got, "not_ready "+jsonString(e["whatsapp"]))
		}
	}
	want := []string{"ready first=true", "not_ready disconnected", "ready first=false", "not_ready stopping"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("readiness log = %v, want %v", got, want)
	}
}

func jsonString(v interface{}) string {
	b, _ := json.Marshal(v)
	return strings.Trim(string(b), `"`)
}

// --- GET /api/health ------------------------------------------------------------------

// newHealthAPI uses the real route table with a nil WhatsApp client, nil
// message store and nil media: the health handler must need none of them.
func newHealthAPI(t *testing.T, l *lifecycle) (http.Handler, string) {
	t.Helper()
	token := newTestToken(t)
	mux := http.NewServeMux()
	registerRESTRoutes(mux, nil, nil, nil, SendPolicy{}, l)
	return newRESTServer(Config{Token: token, Limits: Limits{MaxRequestBytes: 4096}}, mux).Handler, token
}

func getHealth(h http.Handler, method, auth string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/api/health", nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestHealthEndpointRequiresToken(t *testing.T) {
	l, _ := newTestLifecycle()
	l.RESTListening()
	l.Connected(true)
	h, token := newHealthAPI(t, l)
	for name, auth := range map[string]string{"missing": "", "wrong": "Bearer " + newTestToken(t), "basic": "Basic " + token} {
		t.Run(name, func(t *testing.T) {
			rec := getHealth(h, http.MethodGet, auth)
			assertUnauthorized(t, rec, token)
			if strings.Contains(rec.Body.String(), "whatsapp") {
				t.Fatal("401 response reveals the state")
			}
		})
	}
}

func TestHealthEndpointReadyAndNotReady(t *testing.T) {
	buf := captureLogs(t, slog.LevelInfo, true)
	l, _ := newTestLifecycle()
	h, token := newHealthAPI(t, l)
	auth := "Bearer " + token

	check := func(wantCode int, want healthStatus) {
		t.Helper()
		rec := getHealth(h, http.MethodGet, auth)
		if rec.Code != wantCode {
			t.Fatalf("status %d, want %d", rec.Code, wantCode)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
			t.Fatalf("Content-Type %q", ct)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("health response must not be cached")
		}
		if id := rec.Header().Values(requestIDHeader); len(id) != 1 || !requestIDPattern.MatchString(id[0]) {
			t.Fatalf("request ID %q", id)
		}
		var raw map[string]interface{}
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		keys := make([]string, 0, len(raw))
		for k := range raw {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if strings.Join(keys, ",") != "live,policy_version,ready,rest,whatsapp" {
			t.Fatalf("unexpected fields %v", keys)
		}
		got, err := parseHealthBody(rec.Body.Bytes())
		if err != nil || got != want {
			t.Fatalf("body %s parsed as %+v (%v), want %+v", rec.Body.String(), got, err, want)
		}
	}
	check(http.StatusServiceUnavailable, healthStatus{true, false, waConnecting, false, 2})
	l.RESTListening()
	check(http.StatusServiceUnavailable, healthStatus{true, true, waConnecting, false, 2})
	l.Connected(true)
	check(http.StatusOK, healthStatus{true, true, waConnected, true, 2})
	l.Disconnected()
	check(http.StatusServiceUnavailable, healthStatus{true, true, waDisconnected, false, 2})
	l.LoggedOut()
	check(http.StatusServiceUnavailable, healthStatus{true, true, waLoggedOut, false, 2})

	if !strings.Contains(buf.String(), `"route":"health"`) {
		t.Fatalf("health requests must be logged with their route name: %s", buf)
	}
	if strings.Contains(buf.String(), token) {
		t.Fatal("token in logs")
	}

	if rec := getHealth(h, http.MethodPost, auth); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("POST: %d", rec.Code)
	}
}

func TestHealthEndpointHasNoSideEffects(t *testing.T) {
	l, flags := newTestLifecycle()
	l.RESTListening()
	l.Connected(true)
	h, token := newHealthAPI(t, l)
	var calls atomic.Int32
	l.session = func() (bool, bool) { calls.Add(1); return flags.get() }
	l.mu.Lock()
	changed := l.changed
	l.mu.Unlock()
	for i := 0; i < 20; i++ {
		if rec := getHealth(h, http.MethodGet, "Bearer "+token); rec.Code != http.StatusOK {
			t.Fatalf("status %d", rec.Code)
		}
	}
	select {
	case <-changed:
		t.Fatal("a health request changed the lifecycle state")
	default:
	}
	if calls.Load() != 20 {
		t.Fatalf("local session flags read %d times, want once per request", calls.Load())
	}
	assertStatus(t, l, true, waConnected, true)
}

func TestHealthEndpointContainsNoConfidentialData(t *testing.T) {
	l, _ := newTestLifecycle()
	l.RESTListening()
	l.Connected(true)
	h, token := newHealthAPI(t, l)
	rec := getHealth(h, http.MethodGet, "Bearer "+token)
	body := rec.Body.String()
	for _, marker := range []string{token, "@", "sha256", "/", "store", "whatsapp.db", "messages.db", "fingerprint", "error"} {
		if strings.Contains(body, marker) {
			t.Fatalf("health body contains %q: %s", marker, body)
		}
	}
	if len(body) > 120 {
		t.Fatalf("unexpectedly large body: %s", body)
	}
}
