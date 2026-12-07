package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxMonitorBodyBytes = 64 << 10
	maxMonitorLabelLen  = 100
)

// monitorHandler serves /api/monitor.
//
//	GET    -> current policy summary and dynamic monitoring entries
//	POST   -> add an entry      (body: {"jid": "...", "label": "..."})
//	DELETE -> remove an entry   (?jid=...)
//
// POST and DELETE are rejected with 403 unless WHATSAPP_BRIDGE_ALLOW_MONITOR_WRITE
// is true. Even then, entries must be part of the static WHATSAPP_CHAT_ALLOWLIST:
// the dynamic table can narrow, never extend, what is stored. The sync mode
// itself cannot be changed through this endpoint.
func monitorHandler(messageStore *MessageStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		policy := messageStore.policy

		switch r.Method {
		case http.MethodGet:
			jids, err := messageStore.ListMonitoredJIDs()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"success": false, "message": "Failed to read monitoring table"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"success":               true,
				"sync_mode":             policy.Mode,
				"monitor_write_enabled": policy.AllowMonitorWrite,
				"static_allowlist_size": policy.StaticCount(),
				"monitored_jids":        jids,
				"filter_active":         policy.Mode != SyncModeAll,
			})

		case http.MethodPost, http.MethodDelete:
			// Checked before the request body or query is interpreted.
			if !policy.AllowMonitorWrite {
				writeJSON(w, http.StatusForbidden, map[string]interface{}{"success": false, "message": fmt.Sprintf("Monitoring allowlist is read-only (%s=false)", envAllowMonitorWrite)})
				return
			}
			if policy.Mode != SyncModeAllowlist {
				writeJSON(w, http.StatusConflict, map[string]interface{}{"success": false, "message": fmt.Sprintf("Monitoring entries only apply when %s=allowlist", envChatSyncMode)})
				return
			}
			if r.Method == http.MethodPost {
				addMonitoredJID(w, r, messageStore)
			} else {
				removeMonitoredJID(w, r, messageStore)
			}

		default:
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	}
}

// policyHandler serves GET /api/policy: a read-only description of the
// storage policy that the MCP server compares with its own configuration.
// It contains no JIDs, names or message data.
func policyHandler(messageStore *MessageStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"success": false, "message": "Method not allowed"})
			return
		}
		policy := messageStore.policy
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success":                      true,
			"policy_version":               policySemanticsVersion,
			"sync_mode":                    policy.Mode,
			"monitor_write_enabled":        policy.AllowMonitorWrite,
			"static_allowlist_fingerprint": policy.AllowlistFingerprint(),
		})
	}
}

func addMonitoredJID(w http.ResponseWriter, r *http.Request, messageStore *MessageStore) {
	var req MonitoredJID
	body := http.MaxBytesReader(w, r.Body, maxMonitorBodyBytes)
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"success": false, "message": "Body must be JSON with a 'jid' field"})
		return
	}
	jid, err := parseChatJID(normalizeJID(req.JID))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"success": false, "message": "Invalid chat JID: " + err.Error()})
		return
	}
	if !validLabel(req.Label) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"success": false, "message": fmt.Sprintf("Label must be at most %d printable characters", maxMonitorLabelLen)})
		return
	}
	if !messageStore.policy.InStaticAllowlist(jid) {
		writeJSON(w, http.StatusForbidden, map[string]interface{}{"success": false, "message": fmt.Sprintf("Chat is not part of %s", envChatAllowlist)})
		return
	}
	if err := messageStore.AddMonitoredJID(jid, req.Label); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"success": false, "message": "Failed to update monitoring table"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"success": true, "message": fmt.Sprintf("Now monitoring %s", jid)})
}

func removeMonitoredJID(w http.ResponseWriter, r *http.Request, messageStore *MessageStore) {
	jid, err := parseChatJID(normalizeJID(r.URL.Query().Get("jid")))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"success": false, "message": "Invalid chat JID: " + err.Error()})
		return
	}
	removed, err := messageStore.RemoveMonitoredJID(jid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"success": false, "message": "Failed to update monitoring table"})
		return
	}
	if !removed {
		writeJSON(w, http.StatusNotFound, map[string]interface{}{"success": false, "message": fmt.Sprintf("%s was not in the monitoring table", jid)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"success": true, "message": fmt.Sprintf("Stopped monitoring %s", jid)})
}

func validLabel(label string) bool {
	if !utf8.ValidString(label) || utf8.RuneCountInString(label) > maxMonitorLabelLen {
		return false
	}
	return strings.IndexFunc(label, unicode.IsControl) < 0
}

func writeJSON(w http.ResponseWriter, status int, body interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}
