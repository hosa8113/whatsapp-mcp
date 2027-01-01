package main

import (
	"context"
	"errors"
	"time"

	"go.mau.fi/whatsmeow"
)

// Central timeouts of the bridge. Operation timeouts are context deadlines,
// so they cancel the running whatsmeow/SQLite operation, not only the HTTP
// response.
const (
	// HTTP server
	httpReadHeaderTimeout = 10 * time.Second
	httpReadTimeout       = 30 * time.Second // JSON bodies only (<= 512 KiB)
	httpIdleTimeout       = 60 * time.Second
	// Longer than the slowest handler deadline, so deadlines fire first.
	httpWriteTimeout = mediaOperationTimeout + 30*time.Second

	// Operations
	sendTextTimeout       = 60 * time.Second // text / interactive replies incl. device lookups
	mediaOperationTimeout = 5 * time.Minute  // upload or download of up to 64 MiB
	groupInfoTimeout      = 15 * time.Second // name lookup while handling an event
	contactLookupTimeout  = 5 * time.Second  // local session store
	dbOperationTimeout    = 10 * time.Second // single SQLite statement
	connectTimeout        = 60 * time.Second // initial WhatsApp connection
	pairingTimeout        = 3 * time.Minute  // waiting for the QR code scan
	shutdownTimeout       = 15 * time.Second // graceful HTTP shutdown before cancelling operations
	healthcheckTimeout    = 3 * time.Second  // whole `healthcheck` subcommand request
	schemaCheckTimeout    = 2 * time.Minute  // read-only schema guard of both databases at start
)

// dbContext bounds a single SQLite statement.
func dbContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), dbOperationTimeout)
}

// sendOutcome is the result of a send attempt. "unknown" means the message
// may have been delivered and must not be resent automatically. "denied"
// means the send policy refused it before anything was read or sent.
type sendOutcome string

const (
	sendSent    sendOutcome = "sent"
	sendFailed  sendOutcome = "failed"
	sendUnknown sendOutcome = "unknown"
	sendDenied  sendOutcome = "denied"
)

// classifySendError classifies an error returned by SendMessage. Timeouts
// and cancellations happen while the node may already be on its way.
func classifySendError(ctx context.Context, err error) sendOutcome {
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		errors.Is(err, whatsmeow.ErrIQTimedOut) {
		return sendUnknown
	}
	return sendFailed
}

// sendStatusCode maps a send outcome to the HTTP status of /api/send.
func sendStatusCode(o sendOutcome) int {
	switch o {
	case sendSent:
		return 200
	case sendUnknown:
		return 504
	case sendDenied:
		return 403
	default:
		return 500
	}
}

// errorCategory maps errors to a fixed vocabulary for logs and responses.
// Library error texts can contain JIDs and are never logged.
func errorCategory(err error) string {
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, whatsmeow.ErrIQTimedOut):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, whatsmeow.ErrNotConnected), errors.Is(err, whatsmeow.ErrNotLoggedIn):
		return "not_connected"
	case errors.Is(err, errWhatsAppLoggedOut):
		return "logged_out"
	case errors.Is(err, errMediaTooLarge):
		return "too_large"
	default:
		return "upstream_error"
	}
}
