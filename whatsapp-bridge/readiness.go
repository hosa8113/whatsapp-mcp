package main

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"
)

// whatsappState is the WhatsApp connection state reported by GET /api/health.
type whatsappState string

const (
	waConnecting   whatsappState = "connecting"   // start or reconnect, login not confirmed yet
	waPairing      whatsappState = "pairing"      // waiting for the QR code scan
	waConnected    whatsappState = "connected"    // login confirmed by WhatsApp (events.Connected)
	waDegraded     whatsappState = "degraded"     // connected, but keepalive pings are failing
	waDisconnected whatsappState = "disconnected" // connection lost or refused; whatsmeow may reconnect
	waLoggedOut    whatsappState = "logged_out"   // device unlinked; final until the bridge is re-paired
	waStopping     whatsappState = "stopping"     // shutdown started; final
)

var errWhatsAppLoggedOut = errors.New("whatsapp session logged out")

// healthStatus is the body of GET /api/health. It contains no identifiers,
// paths, fingerprints or library texts. Ready is true only if REST accepts
// requests and WhatsApp has confirmed the login of the current connection;
// it does not guarantee that a particular message can be delivered.
type healthStatus struct {
	Live          bool          `json:"live"`
	REST          bool          `json:"rest"`
	WhatsApp      whatsappState `json:"whatsapp"`
	Ready         bool          `json:"ready"`
	PolicyVersion int           `json:"policy_version"`
}

// lifecycle is the single source of the bridge's readiness. whatsmeow
// delivers events from separate goroutines, so every transition is
// serialized here and final states (logged_out, stopping) cannot be left by
// late events.
type lifecycle struct {
	mu        sync.Mutex
	rest      bool
	wa        whatsappState
	everReady bool
	changed   chan struct{} // closed and replaced on every transition

	// session reports the client's local socket and login flags without
	// any network access (whatsmeow IsConnected / IsLoggedIn).
	session func() (connected, loggedIn bool)
}

func newLifecycle(session func() (connected, loggedIn bool)) *lifecycle {
	return &lifecycle{wa: waConnecting, changed: make(chan struct{}), session: session}
}

// transition applies fn under the lock; fn returns false if the event does
// not change the state. Readiness changes are logged after unlocking.
func (l *lifecycle) transition(fn func() bool) {
	l.mu.Lock()
	wasReady := l.readyLocked()
	if !fn() {
		l.mu.Unlock()
		return
	}
	nowReady := l.readyLocked()
	first := nowReady && !l.everReady
	if nowReady {
		l.everReady = true
	}
	state := l.wa
	close(l.changed)
	l.changed = make(chan struct{})
	l.mu.Unlock()

	switch {
	case nowReady && !wasReady:
		appLog.Info("bridge_ready", "first", first)
	case wasReady && !nowReady:
		appLog.Warn("bridge_not_ready", "whatsapp", string(state))
	}
}

// isReady is the only definition of readiness (lifecycle, health body and
// the healthcheck's consistency check).
func isReady(rest bool, state whatsappState) bool { return rest && state == waConnected }

func (l *lifecycle) readyLocked() bool { return isReady(l.rest, l.wa) }

func (l *lifecycle) final() bool { return l.wa == waStopping || l.wa == waLoggedOut }

// RESTListening records that the REST listener accepts requests.
func (l *lifecycle) RESTListening() {
	l.transition(func() bool {
		if l.wa == waStopping || l.rest {
			return false
		}
		l.rest = true
		return true
	})
}

// Pairing records that an unpaired device waits for the QR code scan.
func (l *lifecycle) Pairing() {
	l.transition(func() bool {
		if l.wa != waConnecting {
			return false
		}
		l.wa = waPairing
		return true
	})
}

// PairingFinished moves from pairing to connecting; the login is confirmed
// only by the following Connected event (it may already have arrived).
func (l *lifecycle) PairingFinished() {
	l.transition(func() bool {
		if l.wa != waPairing {
			return false
		}
		l.wa = waConnecting
		return true
	})
}

// Connected handles events.Connected, which whatsmeow emits after the
// server confirmed the login (connect success). An event that arrives
// after its socket is already gone (socketUp false) is stale and ignored.
func (l *lifecycle) Connected(socketUp bool) {
	l.transition(func() bool {
		if l.final() || !socketUp || l.wa == waConnected {
			return false
		}
		l.wa = waConnected
		return true
	})
}

// Disconnected handles every event after which the connection is gone or
// unusable (Disconnected, StreamReplaced, TemporaryBan, ClientOutdated,
// ConnectFailure, CATRefreshError).
func (l *lifecycle) Disconnected() {
	l.transition(func() bool {
		if l.final() || l.wa == waDisconnected {
			return false
		}
		l.wa = waDisconnected
		return true
	})
}

// KeepAliveTimeout marks a connected session as degraded.
func (l *lifecycle) KeepAliveTimeout() {
	l.transition(func() bool {
		if l.wa != waConnected {
			return false
		}
		l.wa = waDegraded
		return true
	})
}

// KeepAliveRestored ends the degraded state only; it never turns another
// state into connected.
func (l *lifecycle) KeepAliveRestored() {
	l.transition(func() bool {
		if l.wa != waDegraded {
			return false
		}
		l.wa = waConnected
		return true
	})
}

// LoggedOut is final: the device was unlinked and needs a new pairing.
func (l *lifecycle) LoggedOut() {
	l.transition(func() bool {
		if l.final() {
			return false
		}
		l.wa = waLoggedOut
		return true
	})
}

// Stopping is called first thing on shutdown; readiness is false from now on.
func (l *lifecycle) Stopping() {
	l.transition(func() bool {
		if l.wa == waStopping {
			return false
		}
		l.wa = waStopping
		l.rest = false
		return true
	})
}

// Status returns the current health. The event state is combined with the
// client's local flags, so a socket that dropped without an event can never
// be reported as connected. No database and no network access.
func (l *lifecycle) Status() healthStatus {
	l.mu.Lock()
	rest, state := l.rest, l.wa
	l.mu.Unlock()
	if (state == waConnected || state == waDegraded) && l.session != nil {
		connected, loggedIn := l.session()
		switch {
		case !connected:
			state = waDisconnected
		case !loggedIn:
			state = waConnecting
		}
	}
	return healthStatus{
		Live:          true,
		REST:          rest,
		WhatsApp:      state,
		Ready:         isReady(rest, state),
		PolicyVersion: policySemanticsVersion,
	}
}

// WaitConnected waits until WhatsApp confirmed the login, bounded by
// timeout and ctx. A logout or shutdown ends the wait with an error.
func (l *lifecycle) WaitConnected(ctx context.Context, timeout time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		l.mu.Lock()
		state, changed := l.wa, l.changed
		l.mu.Unlock()
		switch state {
		case waConnected, waDegraded:
			return nil
		case waLoggedOut:
			return errWhatsAppLoggedOut
		case waStopping:
			return context.Canceled
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return context.DeadlineExceeded
		}
	}
}

// healthHandler serves GET /api/health: 200 if ready, otherwise 503. The
// body always describes the state. Authentication is applied to the whole
// mux like for every other route.
func healthHandler(l *lifecycle) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"success": false, "message": "Method not allowed"})
			return
		}
		status := l.Status()
		code := http.StatusServiceUnavailable
		if status.Ready {
			code = http.StatusOK
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, code, status)
	}
}
