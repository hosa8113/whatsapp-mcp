package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"log"
	"log/slog"
	"net/http"
	"strings"
)

// requireBearerToken wraps next so that every request must carry exactly one
// "Authorization: Bearer <token>" header matching token. Authentication runs
// before next sees the request, so rejected requests never reach a handler
// and their bodies are never read. Tokens in the URL, query or body are not
// considered.
func requireBearerToken(token string, next http.Handler) http.Handler {
	expected := sha256.Sum256([]byte(token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !validBearerHeader(r.Header.Values("Authorization"), expected) {
			writeUnauthorized(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// validBearerHeader accepts exactly one header of the form "Bearer <token>".
// Hashing both sides first makes the comparison constant-time regardless of
// the presented token's length.
func validBearerHeader(values []string, expected [sha256.Size]byte) bool {
	if len(values) != 1 {
		return false
	}
	scheme, credential, found := strings.Cut(values[0], " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || !tokenPattern.MatchString(credential) {
		return false
	}
	presented := sha256.Sum256([]byte(credential))
	return subtle.ConstantTimeCompare(presented[:], expected[:]) == 1
}

func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="whatsapp-bridge"`)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "message": "unauthorized"})
}

// newRESTServer builds the HTTP server for the bridge API. All routes on mux
// are protected by bearer authentication; there is no unauthenticated route.
// The body size limit applies only after successful authentication.
func newRESTServer(cfg Config, mux *http.ServeMux) *http.Server {
	return &http.Server{
		Addr:              cfg.Addr(),
		Handler:           logRequests(requireBearerToken(cfg.Token, limitRequestBody(cfg.Limits.MaxRequestBytes, mux))),
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       httpReadTimeout,
		WriteTimeout:      httpWriteTimeout,
		IdleTimeout:       httpIdleTimeout,
		MaxHeaderBytes:    64 << 10,
		// net/http error texts (e.g. recovered panics) may contain request
		// data; only an event is logged.
		ErrorLog: log.New(eventWriter{event: "http_server_error", level: slog.LevelError}, "", 0),
	}
}
