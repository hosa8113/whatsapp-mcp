package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// limitRequestBody caps every request body. It runs after authentication, so
// unauthenticated requests never get their body read at all. A declared
// Content-Length above the limit is rejected before reading; chunked or
// mislabelled bodies are cut off by http.MaxBytesReader.
func limitRequestBody(max int64, next http.Handler) http.Handler {
	if max <= 0 {
		max = defaultMaxRequestBytes
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > max {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]interface{}{"success": false, "message": "Request body too large"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, max)
		next.ServeHTTP(w, r)
	})
}

// decodeJSONBody decodes exactly one JSON value into v. It answers 413 when
// the body limit is exceeded and 400 for invalid JSON or trailing data, and
// reports whether the handler may continue.
func decodeJSONBody(w http.ResponseWriter, r *http.Request, v interface{}) bool {
	dec := json.NewDecoder(r.Body)
	err := dec.Decode(v)
	if err == nil {
		var extra json.RawMessage
		if err = dec.Decode(&extra); err == io.EOF {
			return true
		} else if err == nil {
			err = errors.New("unexpected data after JSON object")
		}
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]interface{}{"success": false, "message": "Request body too large"})
	} else {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"success": false, "message": "Request body must be a single JSON object"})
	}
	return false
}
