package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net/http"
	"regexp"
	"time"
)

const requestIDHeader = "X-Request-ID"

// Accepted client-supplied request IDs: 16-64 characters [A-Za-z0-9-].
// Anything else is replaced, so no unchecked client value reaches the logs.
var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9-]{16,64}$`)

// routeNames are the only path values that are logged; other paths are
// logged as "unknown" (never the raw URL or query).
var routeNames = map[string]string{
	"/api/send":     "send",
	"/api/download": "download",
	"/api/monitor":  "monitor",
	"/api/policy":   "policy",
}

var loggedMethods = map[string]bool{
	http.MethodGet: true, http.MethodPost: true, http.MethodPut: true, http.MethodPatch: true,
	http.MethodDelete: true, http.MethodHead: true, http.MethodOptions: true,
}

type requestIDKey struct{}

func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "unavailable"
	}
	return hex.EncodeToString(b[:])
}

// requestIDFrom returns the validated request ID of the incoming request or
// a new random one. Multiple header values are treated as invalid.
func requestIDFrom(r *http.Request) string {
	if v := r.Header.Values(requestIDHeader); len(v) == 1 && requestIDPattern.MatchString(v[0]) {
		return v[0]
	}
	return newRequestID()
}

func requestIDOf(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(p []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(p)
}

// logRequests is the outermost middleware: it assigns the request ID, returns
// it in the response header and logs one metadata-only event per request,
// including rejected authentication (status 401).
func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		id := requestIDFrom(r)
		w.Header().Set(requestIDHeader, id)
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), requestIDKey{}, id)))

		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		route, ok := routeNames[r.URL.Path]
		if !ok {
			route = "unknown"
		}
		method := r.Method
		if !loggedMethods[method] {
			method = "OTHER"
		}
		level := slog.LevelInfo
		switch {
		case status >= 500:
			level = slog.LevelError
		case status == http.StatusUnauthorized || status == http.StatusForbidden:
			level = slog.LevelWarn
		}
		appLog.Log(r.Context(), level, "rest_request",
			"request_id", id, "method", method, "route", route, "status", status,
			"duration_ms", time.Since(start).Milliseconds(), "auth_failed", status == http.StatusUnauthorized)
	})
}
