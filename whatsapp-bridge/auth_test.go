package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// recordingHandler is a mock handler that records whether it was invoked.
type recordingHandler struct{ called bool }

func (h *recordingHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.called = true
	w.WriteHeader(http.StatusOK)
}

// readTrackingBody records whether anything attempted to read the request body.
type readTrackingBody struct {
	io.Reader
	read bool
}

func (b *readTrackingBody) Read(p []byte) (int, error) {
	b.read = true
	return b.Reader.Read(p)
}

func (b *readTrackingBody) Close() error { return nil }

// assertUnauthorized checks for a 401 response that carries no token material.
func assertUnauthorized(t *testing.T, rec *httptest.ResponseRecorder, token string) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if got := rec.Header().Get("WWW-Authenticate"); !strings.HasPrefix(got, "Bearer") {
		t.Fatalf("WWW-Authenticate = %q", got)
	}
	if strings.Contains(rec.Body.String(), token) {
		t.Fatal("401 body contains the token")
	}
	for name, values := range rec.Header() {
		for _, v := range values {
			if strings.Contains(v, token) {
				t.Fatalf("response header %s contains the token", name)
			}
		}
	}
}

func TestAuthAcceptsValidBearerToken(t *testing.T) {
	token := newTestToken(t)
	for _, header := range []string{"Bearer " + token, "bearer " + token} {
		next := &recordingHandler{}
		req := httptest.NewRequest(http.MethodGet, "/api/monitor", nil)
		req.Header.Set("Authorization", header)
		rec := httptest.NewRecorder()
		requireBearerToken(token, next).ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !next.called {
			t.Fatalf("valid header rejected: status %d, handler called %v", rec.Code, next.called)
		}
	}
}

func TestAuthRejectsInvalidHeaders(t *testing.T) {
	token := newTestToken(t)
	other := newTestToken(t)
	cases := map[string][]string{
		"missing":                nil,
		"empty value":            {""},
		"scheme only":            {"Bearer"},
		"scheme and space only":  {"Bearer "},
		"wrong token":            {"Bearer " + other},
		"token prefix":           {"Bearer " + token[:len(token)-1]},
		"token with suffix":      {"Bearer " + token + "x"},
		"wrong scheme basic":     {"Basic " + token},
		"wrong scheme token":     {"Token " + token},
		"bare token":             {token},
		"double space":           {"Bearer  " + token},
		"trailing space":         {"Bearer " + token + " "},
		"two credentials":        {"Bearer " + token + ", Bearer " + token},
		"multiple valid headers": {"Bearer " + token, "Bearer " + token},
		"valid plus invalid":     {"Bearer " + token, "Bearer " + other},
	}
	for name, values := range cases {
		t.Run(name, func(t *testing.T) {
			next := &recordingHandler{}
			req := httptest.NewRequest(http.MethodPost, "/api/send", strings.NewReader(`{}`))
			for _, v := range values {
				req.Header.Add("Authorization", v)
			}
			rec := httptest.NewRecorder()
			requireBearerToken(token, next).ServeHTTP(rec, req)
			assertUnauthorized(t, rec, token)
			if next.called {
				t.Fatal("handler was called despite failed authentication")
			}
		})
	}
}

func TestAuthIgnoresTokenInQuery(t *testing.T) {
	token := newTestToken(t)
	for _, param := range []string{"token", "access_token", "Authorization", "bearer"} {
		next := &recordingHandler{}
		req := httptest.NewRequest(http.MethodGet, "/api/monitor?"+url.Values{param: {token}}.Encode(), nil)
		rec := httptest.NewRecorder()
		requireBearerToken(token, next).ServeHTTP(rec, req)
		assertUnauthorized(t, rec, token)
		if next.called {
			t.Fatalf("handler called with token in query parameter %q", param)
		}
	}
}

func TestAuthIgnoresTokenInBodyAndDoesNotReadIt(t *testing.T) {
	token := newTestToken(t)
	bodies := map[string]string{
		"application/json":                  `{"token":"` + token + `","access_token":"` + token + `"}`,
		"application/x-www-form-urlencoded": url.Values{"access_token": {token}}.Encode(),
	}
	for contentType, payload := range bodies {
		next := &recordingHandler{}
		body := &readTrackingBody{Reader: strings.NewReader(payload)}
		req := httptest.NewRequest(http.MethodPost, "/api/send", nil)
		req.Body = body
		req.Header.Set("Content-Type", contentType)
		rec := httptest.NewRecorder()
		requireBearerToken(token, next).ServeHTTP(rec, req)
		assertUnauthorized(t, rec, token)
		if next.called {
			t.Fatalf("handler called with token in %s body", contentType)
		}
		if body.read {
			t.Fatalf("request body was read before authentication (%s)", contentType)
		}
	}
}

// The real route table is used with a nil WhatsApp client and nil message
// store: if any handler ran without authentication, the test would panic.
func TestAllRESTEndpointsRequireAuth(t *testing.T) {
	token := newTestToken(t)
	mux := http.NewServeMux()
	registerRESTRoutes(mux, nil, nil, nil, SendPolicy{}, nil)
	handler := requireBearerToken(token, mux)

	endpoints := []struct{ method, path string }{
		{http.MethodPost, "/api/send"},
		{http.MethodPost, "/api/send/check"},
		{http.MethodPost, "/api/download"},
		{http.MethodGet, "/api/monitor"},
		{http.MethodPost, "/api/monitor"},
		{http.MethodDelete, "/api/monitor?jid=123"},
		{http.MethodGet, "/api/policy"},
		{http.MethodGet, "/api/health"},
	}
	headers := map[string]string{
		"no header":   "",
		"wrong token": "Bearer " + newTestToken(t),
		"basic":       "Basic " + token,
	}
	for _, ep := range endpoints {
		for name, header := range headers {
			t.Run(ep.method+" "+ep.path+"/"+name, func(t *testing.T) {
				req := httptest.NewRequest(ep.method, ep.path, strings.NewReader(`{"recipient":"1","message":"x","jid":"1"}`))
				if header != "" {
					req.Header.Set("Authorization", header)
				}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				assertUnauthorized(t, rec, token)
			})
		}
	}
}

func TestNoUnprotectedAlternativeRoutes(t *testing.T) {
	token := newTestToken(t)
	mux := http.NewServeMux()
	registerRESTRoutes(mux, nil, nil, nil, SendPolicy{}, nil)
	handler := requireBearerToken(token, mux)

	paths := []string{"/", "/api", "/api/", "/api/send/", "/API/SEND", "/debug/pprof/", "/health", "/api/qr"}
	for _, p := range paths {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assertUnauthorized(t, rec, token)
	}

	// With a valid token, unknown paths fall through to 404: there are no
	// additional routes beyond the three registered API paths.
	for _, p := range []string{"/", "/debug/pprof/", "/health"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s with valid token: status %d, want 404", p, rec.Code)
		}
	}
}

func TestNewRESTServerIsProtectedAndHasTimeouts(t *testing.T) {
	token := newTestToken(t)
	cfg := Config{Host: "127.0.0.1", Port: 18080, Token: token}
	mux := http.NewServeMux()
	next := &recordingHandler{}
	mux.Handle("/api/monitor", next)
	srv := newRESTServer(cfg, mux)

	if srv.Addr != "127.0.0.1:18080" {
		t.Fatalf("Addr = %q", srv.Addr)
	}
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Fatal("server timeouts must all be set")
	}
	if srv.ReadHeaderTimeout > 30*time.Second {
		t.Fatalf("ReadHeaderTimeout too long: %v", srv.ReadHeaderTimeout)
	}

	// Exercise the real server handler over a loopback listener.
	ts := httptest.NewServer(srv.Handler)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/monitor")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || next.called {
		t.Fatalf("unauthenticated request: status %d, handler called %v", resp.StatusCode, next.called)
	}

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/monitor", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !next.called {
		t.Fatalf("authenticated request: status %d, handler called %v", resp.StatusCode, next.called)
	}
}
