package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const testBodyLimit = 1024

// newLimitedAPI serves a JSON echo handler behind the production middleware chain.
func newLimitedAPI(t *testing.T) (*httptest.Server, string, *bool) {
	t.Helper()
	token := newTestToken(t)
	called := false
	mux := http.NewServeMux()
	mux.HandleFunc("/api/echo", func(w http.ResponseWriter, r *http.Request) {
		called = true
		var v map[string]interface{}
		if !decodeJSONBody(w, r, &v) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"success": true})
	})
	cfg := Config{Host: "127.0.0.1", Port: 0, Token: token, Limits: Limits{MaxRequestBytes: testBodyLimit}}
	ts := httptest.NewServer(newRESTServer(cfg, mux).Handler)
	t.Cleanup(ts.Close)
	return ts, token, &called
}

// jsonOfSize returns a valid JSON object of exactly n bytes.
func jsonOfSize(n int) string {
	prefix, suffix := `{"pad":"`, `"}`
	return prefix + strings.Repeat("a", n-len(prefix)-len(suffix)) + suffix
}

func post(t *testing.T, url, token string, body io.Reader, contentLength int64) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, body)
	req.ContentLength = contentLength
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, string(data)
}

func TestRequestBodyLimits(t *testing.T) {
	ts, token, _ := newLimitedAPI(t)
	url := ts.URL + "/api/echo"
	exact := jsonOfSize(testBodyLimit)
	over := jsonOfSize(testBodyLimit + 1)

	cases := []struct {
		name   string
		body   io.Reader
		length int64
		want   int
	}{
		{"valid small", strings.NewReader(`{"a":1}`), 7, http.StatusOK},
		{"exactly at limit", strings.NewReader(exact), int64(len(exact)), http.StatusOK},
		{"over limit with content-length", strings.NewReader(over), int64(len(over)), http.StatusRequestEntityTooLarge},
		// ContentLength -1 makes the client use chunked transfer encoding.
		{"chunked over limit", io.MultiReader(strings.NewReader(over)), -1, http.StatusRequestEntityTooLarge},
		{"chunked far over limit", io.MultiReader(bytes.NewReader(bytes.Repeat([]byte(" "), 10*testBodyLimit)), strings.NewReader("{}")), -1, http.StatusRequestEntityTooLarge},
		{"invalid json", strings.NewReader(`{"a":`), 5, http.StatusBadRequest},
		{"not json", strings.NewReader(`hello`), 5, http.StatusBadRequest},
		{"two objects", strings.NewReader(`{"a":1}{"b":2}`), 14, http.StatusBadRequest},
		{"trailing garbage", strings.NewReader(`{"a":1} x`), 9, http.StatusBadRequest},
		{"trailing whitespace ok", strings.NewReader("{\"a\":1}\n  "), 10, http.StatusOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp, body := post(t, url, token, c.body, c.length)
			if resp.StatusCode != c.want {
				t.Fatalf("status %d, want %d (%s)", resp.StatusCode, c.want, body)
			}
		})
	}
}

func TestDeclaredOversizeRejectedBeforeHandler(t *testing.T) {
	ts, token, called := newLimitedAPI(t)
	over := jsonOfSize(testBodyLimit + 1)
	resp, _ := post(t, ts.URL+"/api/echo", token, strings.NewReader(over), int64(len(over)))
	if resp.StatusCode != http.StatusRequestEntityTooLarge || *called {
		t.Fatalf("status %d, handler called %v", resp.StatusCode, *called)
	}
}

func TestAuthenticationBeforeBodyProcessing(t *testing.T) {
	token := newTestToken(t)
	next := &recordingHandler{}
	body := &readTrackingBody{Reader: strings.NewReader(jsonOfSize(10 * testBodyLimit))}
	req := httptest.NewRequest(http.MethodPost, "/api/send", nil)
	req.Body = body
	req.ContentLength = int64(10 * testBodyLimit)
	rec := httptest.NewRecorder()
	cfg := Config{Token: token, Limits: Limits{MaxRequestBytes: testBodyLimit}}
	mux := http.NewServeMux()
	mux.Handle("/", next)
	newRESTServer(cfg, mux).Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated oversized request: %d, want 401 (auth first)", rec.Code)
	}
	if body.read || next.called {
		t.Fatal("body read or handler called before authentication")
	}
}

func TestBodyErrorsContainNoRequestData(t *testing.T) {
	ts, token, _ := newLimitedAPI(t)
	for _, payload := range []string{`{"secret":"SYNTHETIC-MARKER"`, `{"a":"SYNTHETIC-MARKER"}{}`, jsonOfSize(testBodyLimit+10) + "SYNTHETIC-MARKER"} {
		resp, body := post(t, ts.URL+"/api/echo", token, strings.NewReader(payload), int64(len(payload)))
		if resp.StatusCode == http.StatusOK || strings.Contains(body, "SYNTHETIC-MARKER") || strings.Contains(body, token) {
			t.Fatalf("status %d, body %q", resp.StatusCode, body)
		}
	}
}

func TestRuntimeDirConfig(t *testing.T) {
	token := newTestToken(t)
	base := t.TempDir()
	cfg, err := loadConfig(envMap(map[string]string{envBridgeToken: token}))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{cfg.Dirs.Store, cfg.Dirs.MediaDownload, cfg.Dirs.MediaUpload} {
		if !filepath.IsAbs(d) {
			t.Fatalf("runtime dir %q not absolute", d)
		}
	}
	if filepath.Base(cfg.Dirs.Store) != "store" || filepath.Base(cfg.Dirs.MediaUpload) != "uploads" || filepath.Base(cfg.Dirs.MediaDownload) != "downloads" {
		t.Fatalf("unexpected defaults: %+v", cfg.Dirs)
	}
	if cfg.Limits != (Limits{MaxRequestBytes: defaultMaxRequestBytes, MaxUploadBytes: defaultMaxMediaBytes, MaxDownloadBytes: defaultMaxMediaBytes, MaxConcurrentMedia: defaultMaxConcurrentMedia}) {
		t.Fatalf("unexpected default limits: %+v", cfg.Limits)
	}

	s, d, u := filepath.Join(base, "s"), filepath.Join(base, "d"), filepath.Join(base, "u")
	invalid := []map[string]string{
		{envStoreDir: s, envMediaDownloadDir: d, envMediaUploadDir: s},                           // equal
		{envStoreDir: s, envMediaDownloadDir: d, envMediaUploadDir: filepath.Join(s, "up")},      // upload inside store
		{envStoreDir: filepath.Join(u, "store"), envMediaDownloadDir: d, envMediaUploadDir: u},   // store inside upload
		{envStoreDir: s, envMediaDownloadDir: filepath.Join(u, "dl"), envMediaUploadDir: u},      // download inside upload
		{envStoreDir: s, envMediaDownloadDir: d, envMediaUploadDir: filepath.Join(d, "..", "d")}, // equal after cleaning
		{envStoreDir: "/", envMediaDownloadDir: d, envMediaUploadDir: u},
		{envStoreDir: s + "?mode=memory", envMediaDownloadDir: d, envMediaUploadDir: u},
		{envStoreDir: s + "\n", envMediaDownloadDir: d, envMediaUploadDir: u},
		{envMaxRequestBytes: "0"}, {envMaxRequestBytes: "1023"}, {envMaxRequestBytes: strconv.Itoa(maxMaxRequestBytes + 1)},
		{envMaxUploadBytes: "0"}, {envMaxUploadBytes: "-5"}, {envMaxUploadBytes: "1e6"}, {envMaxDownloadBytes: "2147483648"},
	}
	for _, env := range invalid {
		env[envBridgeToken] = token
		if _, err := loadConfig(envMap(env)); err == nil {
			t.Errorf("invalid runtime configuration accepted: %v", env)
		}
	}
	if !isWithin(filepath.Join(s, "x"), s) || isWithin(s+"x", s) || !isWithin(s, s) {
		t.Fatal("isWithin must compare path components, not string prefixes")
	}
}
