package main

import (
	"context"
	"net/http"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/types"
)

// sendDeps are the operations of /api/send. They are injected so tests can
// prove that a refused request never reads a file or reaches WhatsApp.
type sendDeps struct {
	policy     SendPolicy
	acquire    func() bool
	release    func()
	readUpload func(requested string) (*UploadedMedia, error)
	send       func(ctx context.Context, to types.JID, req SendMessageRequest, media *UploadedMedia) (sendOutcome, string)
}

func newSendDeps(policy SendPolicy, client *whatsmeow.Client, media *MediaDirs) sendDeps {
	return sendDeps{
		policy:     policy,
		acquire:    func() bool { return media.tryAcquire() },
		release:    func() { media.release() },
		readUpload: func(requested string) (*UploadedMedia, error) { return media.ReadUpload(requested) },
		send: func(ctx context.Context, to types.JID, req SendMessageRequest, upload *UploadedMedia) (sendOutcome, string) {
			return sendWhatsAppMessageEx(ctx, client, to, req.Message, upload, req.ReplyID, req.ReplyType, req.ContextID)
		},
	}
}

// SendMessageResponse represents the response for the send message API
type SendMessageResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	// Status is "sent", "failed", "unknown" (may have been delivered; do not
	// resend) or "denied" (refused by the send policy, definitely not sent).
	Status string `json:"status,omitempty"`
	// Error is a fixed category for refused requests, e.g. "send_disabled".
	Error string `json:"error,omitempty"`
}

var sendRefusalMessages = map[string]string{
	sendDeniedDisabled:   "Sending is disabled on the bridge (" + envSendMode + "=none); the message was not sent",
	sendDeniedNotAllowed: "Recipient is not in " + envSendAllowlist + "; the message was not sent",
}

// authorizeRecipient normalizes the recipient and applies the send policy.
// It writes the refusal (400 or 403) itself and reports whether the handler
// may continue. Nothing about the recipient is logged or echoed.
func authorizeRecipient(w http.ResponseWriter, r *http.Request, policy SendPolicy, raw string) (types.JID, bool) {
	to, err := normalizeRecipient(raw)
	if err != nil {
		appLog.Warn("send_denied", "request_id", requestIDOf(r.Context()), "reason", sendInvalidRecipient)
		writeJSON(w, http.StatusBadRequest, SendMessageResponse{Success: false, Status: string(sendFailed), Error: sendInvalidRecipient,
			Message: "Invalid recipient: " + err.Error() + "; the message was not sent"})
		return types.JID{}, false
	}
	if reason := policy.Decide(to); reason != "" {
		appLog.Warn("send_denied", "request_id", requestIDOf(r.Context()), "reason", reason)
		writeJSON(w, sendStatusCode(sendDenied), SendMessageResponse{Success: false, Status: string(sendDenied), Error: reason,
			Message: sendRefusalMessages[reason]})
		return types.JID{}, false
	}
	return to, true
}

// sendHandler serves POST /api/send. Order: (authentication by the mux
// wrapper), bounded body decoding, syntax checks, recipient normalization,
// send policy - and only then media slots, reading the upload and sending.
func sendHandler(d sendDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req SendMessageRequest
		if !decodeJSONBody(w, r, &req) {
			return
		}
		if req.Recipient == "" {
			http.Error(w, "Recipient is required", http.StatusBadRequest)
			return
		}
		if req.Message == "" && req.MediaPath == "" && req.ReplyID == "" {
			http.Error(w, "Message or media path is required", http.StatusBadRequest)
			return
		}

		to, ok := authorizeRecipient(w, r, d.policy, req.Recipient)
		if !ok {
			return
		}

		// The deadline cancels upload and send; a disconnecting client cancels too.
		timeout := sendTextTimeout
		if req.MediaPath != "" {
			timeout = mediaOperationTimeout
			if !d.acquire() {
				writeJSON(w, http.StatusServiceUnavailable, SendMessageResponse{Success: false, Status: string(sendFailed), Message: "Too many concurrent media operations, try again later"})
				return
			}
			defer d.release()
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()

		// Media is only ever read from the upload directory, before anything is sent
		var upload *UploadedMedia
		if req.MediaPath != "" {
			var err error
			if upload, err = d.readUpload(req.MediaPath); err != nil {
				writeJSON(w, mediaErrorStatus(err), SendMessageResponse{Success: false, Status: string(sendFailed), Message: err.Error()})
				return
			}
		}

		// Send the message (no content, recipient or path is logged)
		outcome, message := d.send(ctx, to, req, upload)
		appLog.Info("message_send_result", "request_id", requestIDOf(r.Context()), "outcome", string(outcome),
			"has_media", upload != nil, "interactive_reply", req.ReplyID != "")

		writeJSON(w, sendStatusCode(outcome), SendMessageResponse{
			Success: outcome == sendSent,
			Message: message,
			Status:  string(outcome),
		})
	}
}

// sendCheckHandler serves POST /api/send/check {"recipient": "..."}: the same
// normalization and policy decision as /api/send, without reading media or
// contacting WhatsApp. The MCP server calls it before it processes local
// media files, so unauthorized requests never trigger file reads or ffmpeg.
// It only answers what /api/send would answer for a refused recipient.
func sendCheckHandler(policy SendPolicy) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Recipient string `json:"recipient"`
		}
		if !decodeJSONBody(w, r, &req) {
			return
		}
		if req.Recipient == "" {
			http.Error(w, "Recipient is required", http.StatusBadRequest)
			return
		}
		if _, ok := authorizeRecipient(w, r, policy, req.Recipient); !ok {
			return
		}
		writeJSON(w, http.StatusOK, SendMessageResponse{Success: true, Status: "allowed", Message: "Recipient is permitted by the send policy"})
	}
}
