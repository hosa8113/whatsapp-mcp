package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"time"
	_ "time/tzdata" // Europe/Zurich must be available even without system tzdata

	waLog "go.mau.fi/whatsmeow/util/log"
)

const (
	envLogLevel    = "WHATSAPP_LOG_LEVEL"
	envLogFormat   = "WHATSAPP_LOG_FORMAT"
	envLogTimezone = "WHATSAPP_LOG_TIMEZONE"

	defaultLogTimezone = "Europe/Zurich"
	logComponent       = "bridge"
)

// LogConfig is the validated logging configuration shared (by semantics)
// with the Python MCP server.
type LogConfig struct {
	Level    slog.Level
	JSON     bool
	Location *time.Location
}

func loadLogConfig(getenv func(string) string) (LogConfig, error) {
	cfg := LogConfig{Level: slog.LevelInfo}
	switch getenv(envLogLevel) {
	case "", "INFO":
	case "DEBUG":
		cfg.Level = slog.LevelDebug
	case "WARN":
		cfg.Level = slog.LevelWarn
	case "ERROR":
		cfg.Level = slog.LevelError
	default:
		return LogConfig{}, fmt.Errorf("%s must be one of: DEBUG, INFO, WARN, ERROR", envLogLevel)
	}
	switch getenv(envLogFormat) {
	case "", "text":
	case "json":
		cfg.JSON = true
	default:
		return LogConfig{}, fmt.Errorf("%s must be text or json", envLogFormat)
	}
	tz := getenv(envLogTimezone)
	if tz == "" {
		tz = defaultLogTimezone
	}
	loc, err := time.LoadLocation(tz)
	if err != nil || strings.EqualFold(tz, "local") {
		return LogConfig{}, fmt.Errorf("%s must be an IANA time zone such as Europe/Zurich or UTC", envLogTimezone)
	}
	cfg.Location = loc
	return cfg, nil
}

// appLog is the application logger. Until main configures it, nothing is logged.
var appLog = slog.New(slog.NewTextHandler(io.Discard, nil))

// newLogger writes one event per line to w (stderr in production). The
// message is the stable event name; only explicitly passed, non-personal
// attributes are logged. Attribute values are escaped by slog, so control
// characters cannot forge additional log lines.
func newLogger(cfg LogConfig, w io.Writer) *slog.Logger {
	opts := &slog.HandlerOptions{
		Level: cfg.Level,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) > 0 {
				return a
			}
			switch a.Key {
			case slog.TimeKey:
				return slog.String(slog.TimeKey, a.Value.Time().In(cfg.Location).Format("2006-01-02T15:04:05.000Z07:00"))
			case slog.MessageKey:
				a.Key = "event"
			}
			return a
		},
	}
	var h slog.Handler
	if cfg.JSON {
		h = slog.NewJSONHandler(w, opts)
	} else {
		h = slog.NewTextHandler(w, opts)
	}
	return slog.New(h).With("component", logComponent)
}

// waLogAdapter routes whatsmeow logs through appLog without any library
// text. whatsmeow formats JIDs, message IDs, contact data and complete
// protocol nodes into its log arguments, so arguments are always discarded.
// The format string is not logged either, because the adapter cannot verify
// every caller. Known, diagnostically relevant format strings are mapped to
// fixed event names (whatsmeowEvents); everything else becomes the generic
// event "library_log" with only module and level.
type waLogAdapter struct {
	module string
}

// whatsmeowEvents maps exact whatsmeow format strings to our own event names.
// TestWhatsmeowEventTemplatesExist verifies that each key still exists in the
// library source, so a whatsmeow update cannot silently disable a mapping.
var whatsmeowEvents = map[string]string{
	"Client outdated (405) connect failure (client version: %s)":             "whatsmeow_client_outdated",
	"Temporary ban connect failure: %s":                                      "whatsmeow_temporary_ban",
	"Got %s connect failure, sending LoggedOut event and deleting session":   "whatsmeow_session_invalidated",
	"Unknown connect failure: %s":                                            "whatsmeow_connect_failure",
	"Got %d/%s connect failure, assuming automatic reconnect will handle it": "whatsmeow_connect_failure",
	"Got %d/%s connect failure, refreshing CAT before reconnecting...":       "whatsmeow_connect_failure",
	"Initial connection failed but reconnecting in background (%v)":          "whatsmeow_initial_connect_failed",
	"Error reconnecting after autoreconnect sleep: %v":                       "whatsmeow_reconnect_failed",
	"Got 515 code, reconnecting...":                                          "whatsmeow_reconnect_515",
	"Unknown stream error: %s":                                               "whatsmeow_stream_error",
	"Got %s stream error, refreshing CAT before reconnecting...":             "whatsmeow_stream_error",
	"Error reading from websocket: %v":                                       "whatsmeow_websocket_error",
	"Keepalive timed out":                                                    "whatsmeow_keepalive_timeout",
	"Failed to send keepalive: %v":                                           "whatsmeow_keepalive_failed",
	"Successfully authenticated":                                             "whatsmeow_authenticated",
	"Error decrypting message %s from %s: %v":                                "whatsmeow_decrypt_failed",
	"Failed to download history sync: %v":                                    "whatsmeow_history_sync_failed",
	"History sync handler panicked: %v\n%s":                                  "whatsmeow_history_sync_panic",
	"Message decryption for %s panicked: %v\n%s":                             "whatsmeow_decrypt_panic",
}

var safeModuleName = regexp.MustCompile(`^[A-Za-z]{1,32}(/[A-Za-z]{1,32}){0,4}$`)

func newWALogger(module string) waLog.Logger { return waLogAdapter{module: module} }

func (l waLogAdapter) log(level slog.Level, template string) {
	if !appLog.Enabled(context.Background(), level) {
		return
	}
	module := l.module
	if !safeModuleName.MatchString(module) {
		module = "other"
	}
	event, known := whatsmeowEvents[template]
	if !known {
		event = "library_log"
	}
	appLog.Log(context.Background(), level, event, "library", "whatsmeow", "module", module)
}

func (l waLogAdapter) Warnf(msg string, _ ...any)  { l.log(slog.LevelWarn, msg) }
func (l waLogAdapter) Errorf(msg string, _ ...any) { l.log(slog.LevelError, msg) }
func (l waLogAdapter) Infof(msg string, _ ...any)  { l.log(slog.LevelInfo, msg) }
func (l waLogAdapter) Debugf(msg string, _ ...any) { l.log(slog.LevelDebug, msg) }
func (l waLogAdapter) Sub(module string) waLog.Logger {
	return waLogAdapter{module: l.module + "/" + module}
}

// eventWriter turns free-text log output of the standard library (net/http
// server errors, log package) into a single event without the text, which
// may contain panic values or request data.
type eventWriter struct {
	event string
	level slog.Level
}

func (e eventWriter) Write(p []byte) (int, error) {
	appLog.Log(context.Background(), e.level, e.event)
	return len(p), nil
}
