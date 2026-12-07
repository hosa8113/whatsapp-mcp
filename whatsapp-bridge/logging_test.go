package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.mau.fi/whatsmeow"
	waProto "go.mau.fi/whatsmeow/binary/proto"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"
)

// Synthetic confidential markers that must never appear in any log output.
const (
	markerContent  = "SYNTHETIC-CONTENT-MARKER"
	markerName     = "SYNTHETIC-NAME-MARKER"
	markerPath     = "/synthetic/private/path-marker.jpg"
	markerMsgID    = "SYNTHETICMSGID0001"
	markerLabel    = "SYNTHETIC-LABEL-MARKER"
	markerQR       = "2@SYNTHETIC-QR-PAIRING-DATA"
	markerPhone    = "10000000001"
	markerLIDDigit = "100000000000001"
)

// captureLogs routes appLog into a buffer for the duration of the test.
func captureLogs(t *testing.T, level slog.Level, jsonFormat bool) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	old := appLog
	appLog = newLogger(LogConfig{Level: level, JSON: jsonFormat, Location: time.UTC}, buf)
	t.Cleanup(func() { appLog = old })
	return buf
}

func assertNoMarkers(t *testing.T, logs string, extra ...string) {
	t.Helper()
	for _, m := range append([]string{markerContent, markerName, markerPath, markerMsgID, markerLabel, markerQR, markerPhone, markerLIDDigit}, extra...) {
		if m != "" && strings.Contains(logs, m) {
			t.Fatalf("log output contains confidential marker %q:\n%s", m, logs)
		}
	}
}

// --- configuration -------------------------------------------------------------

func TestLoadLogConfig(t *testing.T) {
	valid := map[string]slog.Level{"": slog.LevelInfo, "DEBUG": slog.LevelDebug, "INFO": slog.LevelInfo, "WARN": slog.LevelWarn, "ERROR": slog.LevelError}
	for raw, want := range valid {
		cfg, err := loadLogConfig(envMap(map[string]string{envLogLevel: raw}))
		if err != nil || cfg.Level != want {
			t.Fatalf("level %q: %v %v", raw, cfg.Level, err)
		}
	}
	for _, raw := range []string{"info", "TRACE", "WARNING", "debug ", "0"} {
		if _, err := loadLogConfig(envMap(map[string]string{envLogLevel: raw})); err == nil {
			t.Fatalf("invalid level %q accepted", raw)
		}
	}
	for raw, json := range map[string]bool{"": false, "text": false, "json": true} {
		cfg, err := loadLogConfig(envMap(map[string]string{envLogFormat: raw}))
		if err != nil || cfg.JSON != json {
			t.Fatalf("format %q: %v", raw, err)
		}
	}
	for _, raw := range []string{"JSON", "yaml", "logfmt"} {
		if _, err := loadLogConfig(envMap(map[string]string{envLogFormat: raw})); err == nil {
			t.Fatalf("invalid format %q accepted", raw)
		}
	}
	cfg, err := loadLogConfig(envMap(map[string]string{}))
	if err != nil || cfg.Location.String() != "Europe/Zurich" {
		t.Fatalf("default timezone: %v %v", cfg.Location, err)
	}
	if cfg, err := loadLogConfig(envMap(map[string]string{envLogTimezone: "UTC"})); err != nil || cfg.Location != time.UTC {
		t.Fatalf("UTC: %v", err)
	}
	for _, raw := range []string{"Local", "Mars/Olympus", "../etc/passwd", "+01:00"} {
		if _, err := loadLogConfig(envMap(map[string]string{envLogTimezone: raw})); err == nil {
			t.Fatalf("invalid timezone %q accepted", raw)
		}
	}
	// Invalid logging configuration fails the whole configuration (before any session is opened).
	if _, err := loadConfig(envMap(map[string]string{envBridgeToken: newTestToken(t), envLogLevel: "TRACE"})); err == nil {
		t.Fatal("loadConfig accepted invalid log level")
	}
}

func TestJSONLogFormat(t *testing.T) {
	loc, _ := time.LoadLocation("Europe/Zurich")
	buf := &bytes.Buffer{}
	l := newLogger(LogConfig{Level: slog.LevelDebug, JSON: true, Location: loc}, buf)
	l.Info("event_one", "count", 3)
	l.Debug("event_two", "flag", true)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 lines, got %d", len(lines))
	}
	for _, line := range lines {
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("invalid JSON line %q: %v", line, err)
		}
		if m["component"] != "bridge" || m["event"] == nil || m["level"] == nil {
			t.Fatalf("missing fields: %v", m)
		}
		ts, err := time.Parse(time.RFC3339Nano, m["time"].(string))
		if err != nil {
			t.Fatalf("time not ISO-8601: %v", m["time"])
		}
		if _, off := ts.Zone(); off != func() int { _, o := time.Now().In(loc).Zone(); return o }() {
			t.Fatalf("time not in Europe/Zurich: %v", m["time"])
		}
	}
}

func TestTextLogFormatAndInjection(t *testing.T) {
	buf := &bytes.Buffer{}
	l := newLogger(LogConfig{Level: slog.LevelInfo, Location: time.UTC}, buf)
	l.Info("injection_test", "value", "x\nlevel=ERROR event=forged\r\x1b[31m")
	out := buf.String()
	if strings.Count(out, "\n") != 1 {
		t.Fatalf("control characters created extra lines: %q", out)
	}
	if !strings.Contains(out, "component=bridge") || !strings.Contains(out, "event=injection_test") || !strings.Contains(out, "time=") {
		t.Fatalf("unexpected text format: %s", out)
	}
	jbuf := &bytes.Buffer{}
	newLogger(LogConfig{Level: slog.LevelInfo, JSON: true, Location: time.UTC}, jbuf).Info("injection_test", "value", "a\"}\n{\"event\":\"forged\"")
	if strings.Count(jbuf.String(), "\n") != 1 || strings.Contains(jbuf.String(), "\n{") {
		t.Fatalf("JSON injection: %q", jbuf.String())
	}
}

func TestLogsGoToStderrOnly(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "appLog = newLogger(cfg.Log, os.Stderr)") {
		t.Fatal("application logger must write to stderr")
	}
	// stdout is only used for the interactive QR code.
	for _, file := range goSources(t) {
		data, _ := os.ReadFile(file)
		for _, forbidden := range []string{"fmt.Print", "waLog.Stdout", "slog.SetDefault"} {
			if strings.Contains(string(data), forbidden) {
				t.Errorf("%s uses %s", file, forbidden)
			}
		}
		if file != "lifecycle.go" && file != "main.go" && strings.Contains(string(data), "os.Stdout") {
			t.Errorf("%s writes to stdout", file)
		}
	}
}

func goSources(t *testing.T) []string {
	t.Helper()
	files, _ := filepath.Glob("*.go")
	var out []string
	for _, f := range files {
		if !strings.HasSuffix(f, "_test.go") {
			out = append(out, f)
		}
	}
	return out
}

// --- whatsmeow logs --------------------------------------------------------------

func TestWhatsmeowAdapterLogsOnlyOwnEventNames(t *testing.T) {
	buf := captureLogs(t, slog.LevelDebug, true)
	l := newWALogger("Client").Sub("Recv")
	l.Debugf("<message from=%q id=%q>%s</message>", markerPhone+"@s.whatsapp.net", markerMsgID, markerContent)
	l.Infof("Using contact name: %s", markerName)
	l.Warnf("Failed to download media from %s", markerPath)
	l.Errorf("Unknown stream error: %s", markerQR)
	l.Warnf(markerContent) // even a dynamic format string is never logged
	newWALogger("Client").Sub(markerName).Errorf("x")
	out := buf.String()
	assertNoMarkers(t, out)
	for _, forbidden := range []string{"template", "Unknown stream error", "Using contact name", "%s"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("library text %q logged: %s", forbidden, out)
		}
	}
	var events []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatal(err)
		}
		events = append(events, m["event"].(string)+"@"+m["module"].(string))
	}
	want := []string{"library_log@Client/Recv", "library_log@Client/Recv", "library_log@Client/Recv",
		"whatsmeow_stream_error@Client/Recv", "library_log@Client/Recv", "library_log@other"}
	if strings.Join(events, ",") != strings.Join(want, ",") {
		t.Fatalf("events %v, want %v", events, want)
	}
	// Below the configured level nothing is emitted.
	buf2 := captureLogs(t, slog.LevelWarn, true)
	newWALogger("Client").Debugf("noise %s", markerContent)
	newWALogger("Client").Infof("noise %s", markerContent)
	if buf2.Len() != 0 {
		t.Fatalf("library debug/info emitted at WARN: %s", buf2)
	}
}

// whatsmeowLogFormats returns all string-literal format strings passed to
// logger methods in the whatsmeow source.
func whatsmeowLogFormats(t *testing.T) map[string]bool {
	t.Helper()
	formats := map[string]bool{}
	fset := token.NewFileSet()
	err := filepath.WalkDir("../whatsmeow-patched", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				switch sel.Sel.Name {
				case "Debugf", "Infof", "Warnf", "Errorf":
					if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if v, err := strconv.Unquote(lit.Value); err == nil {
							formats[v] = true
						}
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return formats
}

func TestWhatsmeowEventTemplatesExist(t *testing.T) {
	formats := whatsmeowLogFormats(t)
	for template, event := range whatsmeowEvents {
		if !formats[template] {
			t.Errorf("mapped whatsmeow template for %s no longer exists in the library: %q", event, template)
		}
		if !regexp.MustCompile(`^whatsmeow_[a-z0-9_]+$`).MatchString(event) {
			t.Errorf("invalid event name %q", event)
		}
	}
}

// The adapter is only safe if whatsmeow never passes dynamic data as the
// format string. This guards the assumption across whatsmeow updates.
func TestWhatsmeowUsesConstantLogFormats(t *testing.T) {
	fset := token.NewFileSet()
	checked := 0
	err := filepath.WalkDir("../whatsmeow-patched", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch sel.Sel.Name {
			case "Debugf", "Infof", "Warnf", "Errorf":
			default:
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); ok && (pkg.Name == "fmt" || pkg.Name == "errors" || pkg.Name == "log") {
				return true
			}
			if len(call.Args) == 0 {
				return true
			}
			checked++
			if lit, ok := call.Args[0].(*ast.BasicLit); !ok || lit.Kind != token.STRING {
				t.Errorf("%s: logger call with non-constant format string", fset.Position(call.Pos()))
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 250 {
		t.Fatalf("only %d logger calls found; scan is not effective", checked)
	}
}

// --- no confidential data on any level ------------------------------------------

func TestNoConfidentialDataInLogsOnAnyLevel(t *testing.T) {
	for _, level := range []slog.Level{slog.LevelDebug, slog.LevelInfo, slog.LevelWarn, slog.LevelError} {
		for _, jsonFormat := range []bool{false, true} {
			buf := captureLogs(t, level, jsonFormat)
			chat := markerPhone + "@s.whatsapp.net"
			s := newTestStore(t, map[string]string{envChatSyncMode: "allowlist", envChatAllowlist: chat + "," + markerLIDDigit + "@lid", envAllowMonitorWrite: "true"})
			if err := s.StoreChat(chat, markerName, time.Unix(1700000000, 0)); err != nil {
				t.Fatal(err)
			}
			s.AddMonitoredJID(chat, markerLabel)

			// Live message, own message and history sync with synthetic content
			jid, _ := types.ParseJID(chat)
			for _, fromMe := range []bool{false, true} {
				handleMessage(nil, s, eventsMessage{chat: jid, fromMe: fromMe, id: markerMsgID, text: markerContent}.build())
			}
			handleHistorySync(testClient(), s, historyEvent(map[string]bool{chat: false, "10000000009@s.whatsapp.net": true}))
			GetChatName(nil, s, jid, chat, nil, markerPhone)

			// REST calls including failed auth, invalid IDs and query/body data
			token := newTestToken(t)
			media := newTestMediaDirs(t)
			mux := http.NewServeMux()
			registerRESTRoutes(mux, nil, s, media, SendPolicy{Mode: SendModeAll})
			h := newRESTServer(Config{Token: token, Limits: Limits{MaxRequestBytes: 4096}}, mux).Handler
			calls := []struct {
				method, target, body string
				auth                 bool
			}{
				{"POST", "/api/send?q=" + markerContent, `{"recipient":"` + markerPhone + `","message":"` + markerContent + `"}`, true},
				{"POST", "/api/send", `{"recipient":"` + markerPhone + `","media_path":"` + markerPath + `"}`, true},
				{"POST", "/api/download", `{"message_id":"` + markerMsgID + `","chat_jid":"` + chat + `"}`, true},
				{"POST", "/api/monitor", `{"jid":"` + chat + `","label":"` + markerLabel + `"}`, true},
				{"DELETE", "/api/monitor?jid=" + chat, "", true},
				{"GET", "/api/policy", "", true},
				{"POST", "/api/send", `{"message":"` + markerContent + `"}`, false},
				{"GET", "/api/" + markerName + "?token=" + token, "", false},
			}
			for _, c := range calls {
				req := httptest.NewRequest(c.method, c.target, strings.NewReader(c.body))
				req.Header.Set(requestIDHeader, "bad id "+markerContent)
				if c.auth {
					req.Header.Set("Authorization", "Bearer "+token)
				} else {
					req.Header.Set("Authorization", "Bearer "+markerContent+token)
				}
				h.ServeHTTP(httptest.NewRecorder(), req)
			}

			// Library and stdlib free-text logs
			newWALogger("Client").Errorf("failed for %s: %s", chat, markerContent)
			eventWriter{event: "http_server_error", level: slog.LevelError}.Write([]byte("http: panic serving " + markerPath + ": " + markerContent))
			logSyncPolicy(s.policy)

			assertNoMarkers(t, buf.String(), token, chat)
			s.Close()
		}
	}
}

// eventsMessage builds synthetic live messages.
type eventsMessage struct {
	chat   types.JID
	fromMe bool
	id     string
	text   string
}

func (e eventsMessage) build() *events.Message {
	return &events.Message{
		Info: types.MessageInfo{
			MessageSource: types.MessageSource{Chat: e.chat, Sender: e.chat, IsFromMe: e.fromMe},
			ID:            e.id,
			Timestamp:     time.Unix(1700000100, 0),
		},
		Message: &waProto.Message{Conversation: proto.String(e.text)},
	}
}

// --- request IDs -------------------------------------------------------------------

func TestRequestIDsAreAlwaysServerGenerated(t *testing.T) {
	buf := captureLogs(t, slog.LevelInfo, true)
	token := newTestToken(t)
	mux := http.NewServeMux()
	var handlerIDs []string
	mux.HandleFunc("/api/policy", func(w http.ResponseWriter, r *http.Request) {
		handlerIDs = append(handlerIDs, requestIDOf(r.Context()))
		w.WriteHeader(http.StatusOK)
	})
	h := newRESTServer(Config{Token: token}, mux).Handler

	const (
		markerPhoneID = "41790000000-10000000001-synthetic"
		markerNameID  = "Synthetic-Person-Name-Marker"
		validHexID    = "0123456789abcdef0123456789abcdef"
	)
	cases := []struct {
		name    string
		headers []string
		auth    bool
		status  int
	}{
		{"synthetic phone number", []string{markerPhoneID}, true, 200},
		{"synthetic name", []string{markerNameID}, true, 200},
		{"formally valid hex id", []string{validHexID}, true, 200},
		{"multiple headers", []string{validHexID, markerNameID}, true, 200},
		{"no header", nil, true, 200},
		{"unauthenticated with phone marker", []string{markerPhoneID}, false, 401},
		{"unauthenticated with valid hex id", []string{validHexID}, false, 401},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			buf.Reset()
			req := httptest.NewRequest(http.MethodGet, "/api/policy", nil)
			if c.auth {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			for _, v := range c.headers {
				req.Header.Add(requestIDHeader, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != c.status {
				t.Fatalf("status %d, want %d", rec.Code, c.status)
			}
			got := rec.Header().Values(requestIDHeader)
			if len(got) != 1 || !requestIDPattern.MatchString(got[0]) {
				t.Fatalf("response must carry exactly one server-generated ID, got %q", got)
			}
			if seen[got[0]] {
				t.Fatal("request ID reused")
			}
			seen[got[0]] = true
			var entry map[string]interface{}
			if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &entry); err != nil {
				t.Fatalf("log line: %v %q", err, buf.String())
			}
			if entry["event"] != "rest_request" || entry["request_id"] != got[0] || entry["route"] != "policy" ||
				entry["method"] != "GET" || entry["status"] != float64(c.status) || entry["duration_ms"] == nil {
				t.Fatalf("unexpected log entry: %v", entry)
			}
			if c.auth && handlerIDs[len(handlerIDs)-1] != got[0] {
				t.Fatal("handler context carries a different ID than the response")
			}
			out := buf.String() + strings.Join(got, "")
			for _, marker := range []string{markerPhoneID, markerNameID, validHexID, "10000000001", token} {
				if strings.Contains(out, marker) {
					t.Fatalf("incoming value %q reached logs or response", marker)
				}
			}
		})
	}
	if len(seen) != len(cases) {
		t.Fatalf("expected %d distinct IDs, got %d", len(cases), len(seen))
	}
}

func TestNewRequestIDFormatAndUniqueness(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id := newRequestID()
		if !requestIDPattern.MatchString(id) || seen[id] {
			t.Fatalf("invalid or duplicate ID %q", id)
		}
		seen[id] = true
	}
}

func TestFailedAuthIsLoggedWithoutSecrets(t *testing.T) {
	buf := captureLogs(t, slog.LevelInfo, true)
	token := newTestToken(t)
	h := newRESTServer(Config{Token: token}, http.NewServeMux()).Handler
	req := httptest.NewRequest(http.MethodPost, "/api/unknown-"+markerName+"?x="+markerContent, strings.NewReader(markerContent))
	req.Header.Set("Authorization", "Bearer "+markerContent)
	h.ServeHTTP(httptest.NewRecorder(), req)
	var entry map[string]interface{}
	json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &entry)
	if entry["status"] != float64(401) || entry["auth_failed"] != true || entry["level"] != "WARN" || entry["route"] != "unknown" {
		t.Fatalf("auth failure not recognisable: %v", entry)
	}
	assertNoMarkers(t, buf.String(), token)
}

// --- timeouts, cancellation, send outcome --------------------------------------------

func TestSendOutcomeClassification(t *testing.T) {
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	canceled, cancel2 := context.WithCancel(context.Background())
	cancel2()
	live := context.Background()
	cases := []struct {
		ctx  context.Context
		err  error
		want sendOutcome
	}{
		{expired, context.DeadlineExceeded, sendUnknown},
		{canceled, context.Canceled, sendUnknown},
		{live, whatsmeow.ErrIQTimedOut, sendUnknown},
		{live, errors.New("server returned error 479"), sendFailed},
		{live, whatsmeow.ErrNotConnected, sendFailed},
	}
	for _, c := range cases {
		if got := classifySendError(c.ctx, c.err); got != c.want {
			t.Errorf("%v: got %s, want %s", c.err, got, c.want)
		}
	}
	if sendStatusCode(sendUnknown) != 504 || sendStatusCode(sendFailed) != 500 || sendStatusCode(sendSent) != 200 {
		t.Fatal("unexpected status mapping")
	}
	if errorCategory(context.DeadlineExceeded) != "timeout" || errorCategory(context.Canceled) != "canceled" ||
		errorCategory(errors.New(markerContent)) != "upstream_error" {
		t.Fatal("unexpected error categories")
	}
}

// Sending must never be retried after an unclear result: exactly one
// SendMessage call, not inside a loop.
func TestNoAutomaticSendRetry(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	var visit func(n ast.Node, inLoop bool)
	visit = func(n ast.Node, inLoop bool) {
		ast.Inspect(n, func(c ast.Node) bool {
			switch v := c.(type) {
			case *ast.ForStmt:
				if c != n {
					visit(v.Body, true)
					return false
				}
			case *ast.RangeStmt:
				if c != n {
					visit(v.Body, true)
					return false
				}
			case *ast.CallExpr:
				if sel, ok := v.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "SendMessage" {
					calls++
					if inLoop {
						t.Errorf("%s: SendMessage inside a loop", fset.Position(v.Pos()))
					}
				}
			}
			return true
		})
	}
	visit(f, false)
	if calls != 1 {
		t.Fatalf("expected exactly one SendMessage call, found %d", calls)
	}
}

// Send and download must derive a deadline from the request context, so
// that client disconnects and shutdown cancel them and they cannot run forever.
func TestHandlersUseRequestDeadlines(t *testing.T) {
	var src []byte
	for _, name := range []string{"main.go", "send_handler.go"} {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		src = append(src, b...)
	}
	if n := strings.Count(string(src), "context.WithTimeout(r.Context(), "); n != 2 {
		t.Fatalf("expected 2 request-scoped deadlines (send, download), found %d", n)
	}
	for _, d := range []time.Duration{sendTextTimeout, mediaOperationTimeout} {
		if d <= 0 || d >= httpWriteTimeout {
			t.Fatalf("handler deadline %v must be positive and shorter than the write timeout %v", d, httpWriteTimeout)
		}
	}
}

func TestSendHandlerUsesRequestContextAndReportsOutcome(t *testing.T) {
	s := newTestStore(t, map[string]string{})
	mux := http.NewServeMux()
	registerRESTRoutes(mux, nil, s, newTestMediaDirs(t), SendPolicy{Mode: SendModeAll})
	token := newTestToken(t)
	h := newRESTServer(Config{Token: token}, mux).Handler
	req := httptest.NewRequest(http.MethodPost, "/api/send", strings.NewReader(`{"recipient":"10000000009","message":"x"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var body SendMessageResponse
	json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != 500 || body.Status != "failed" || body.Success {
		t.Fatalf("not connected must be a definite failure: %d %+v", rec.Code, body)
	}
}

func TestRequestCancellationReachesHandler(t *testing.T) {
	started, observed := make(chan struct{}), make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/policy", func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
			observed <- r.Context().Err()
		case <-time.After(5 * time.Second):
			observed <- nil
		}
	})
	token := newTestToken(t)
	ts := httptest.NewServer(newRESTServer(Config{Token: token}, mux).Handler)
	defer ts.Close()
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/policy", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	go func() { <-started; cancel() }()
	http.DefaultClient.Do(req)
	select {
	case err := <-observed:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("handler did not observe the client cancellation: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler still running")
	}
}

func TestMediaOperationAbortsOnDeadline(t *testing.T) {
	media := newTestMediaDirs(t)
	media.MaxDownloadBytes = 1 << 30
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := media.writeDownload("image-slow.jpg", func(f *limitedFile) error {
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(10 * time.Millisecond):
				if _, err := f.Write([]byte("chunk")); err != nil {
					return err
				}
			}
		}
	})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatalf("simulated media operation not aborted: %v after %v", err, time.Since(start))
	}
	if mediaErrorStatus(err) != http.StatusGatewayTimeout {
		t.Fatalf("timeout status %d", mediaErrorStatus(err))
	}
	entries, _ := os.ReadDir(media.downloadDirAbsPath)
	if len(entries) != 0 {
		t.Fatal("aborted download left files behind")
	}
}

func TestMediaConcurrencyLimit(t *testing.T) {
	media := newTestMediaDirs(t) // limit 2
	if !media.tryAcquire() || !media.tryAcquire() {
		t.Fatal("slots not available")
	}
	s := newTestStore(t, map[string]string{envChatSyncMode: "all"})
	mux := http.NewServeMux()
	registerRESTRoutes(mux, nil, s, media, SendPolicy{Mode: SendModeAll})
	token := newTestToken(t)
	h := newRESTServer(Config{Token: token}, mux).Handler
	for _, c := range []struct{ path, body string }{
		{"/api/download", `{"message_id":"X","chat_jid":"10000000001@s.whatsapp.net"}`},
		{"/api/send", `{"recipient":"10000000009","media_path":"a.jpg"}`},
	} {
		req := httptest.NewRequest(http.MethodPost, c.path, strings.NewReader(c.body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s with exhausted slots: %d", c.path, rec.Code)
		}
	}
	media.release()
	if !media.tryAcquire() {
		t.Fatal("released slot not reusable")
	}
}

// --- pairing ---------------------------------------------------------------------------

type fakeQR struct {
	items      []whatsmeow.QRChannelItem
	connectErr error
	connects   int
	qrRequests int
}

func (f *fakeQR) GetQRChannel(ctx context.Context) (<-chan whatsmeow.QRChannelItem, error) {
	f.qrRequests++
	ch := make(chan whatsmeow.QRChannelItem, len(f.items))
	for _, it := range f.items {
		ch <- it
	}
	close(ch) // like whatsmeow, the channel is closed when pairing ends
	return ch, nil
}

func (f *fakeQR) Connect() error { f.connects++; return f.connectErr }

func TestPairingQRCodeOnlyOnTerminalOutput(t *testing.T) {
	logs := captureLogs(t, slog.LevelDebug, true)
	out := &bytes.Buffer{}
	q := &fakeQR{items: []whatsmeow.QRChannelItem{{Event: "code", Code: markerQR}, {Event: "success"}}}
	if err := pairWithQRCode(context.Background(), q, out); err != nil {
		t.Fatal(err)
	}
	if out.Len() == 0 || !strings.Contains(out.String(), "Scan this QR code") {
		t.Fatal("QR code not shown on the terminal output")
	}
	assertNoMarkers(t, logs.String())
	if !strings.Contains(logs.String(), "pairing_qr_displayed") || !strings.Contains(logs.String(), "pairing_succeeded") {
		t.Fatalf("pairing events missing: %s", logs)
	}
}

func TestPairingFailures(t *testing.T) {
	captureLogs(t, slog.LevelDebug, true)
	for name, items := range map[string][]whatsmeow.QRChannelItem{
		"timeout":   {{Event: "timeout"}},
		"outdated":  {{Event: "err-client-outdated"}},
		"no result": {},
	} {
		if err := pairWithQRCode(context.Background(), &fakeQR{items: items}, &bytes.Buffer{}); err == nil {
			t.Errorf("%s: pairing reported success", name)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := pairWithQRCode(ctx, &fakeQR{items: nil}, &bytes.Buffer{}); err == nil {
		t.Error("cancelled pairing reported success")
	}
	f, _ := os.CreateTemp(t.TempDir(), "notatty")
	defer f.Close()
	if isInteractiveTerminal(f) {
		t.Fatal("regular file detected as terminal")
	}
}

func TestPairedBridgeStartsHeadless(t *testing.T) {
	logs := captureLogs(t, slog.LevelDebug, true)
	out := &bytes.Buffer{}
	q := &fakeQR{items: []whatsmeow.QRChannelItem{{Event: "code", Code: markerQR}}}
	if err := startSession(context.Background(), q, true, false, out); err != nil {
		t.Fatalf("paired bridge without terminal must start: %v", err)
	}
	if q.connects != 1 || q.qrRequests != 0 || out.Len() != 0 {
		t.Fatalf("connects=%d qrRequests=%d output=%d bytes", q.connects, q.qrRequests, out.Len())
	}
	// A paired bridge with a terminal behaves the same (no QR code).
	q2 := &fakeQR{}
	if err := startSession(context.Background(), q2, true, true, out); err != nil || q2.connects != 1 || q2.qrRequests != 0 {
		t.Fatalf("paired with terminal: %v %+v", err, q2)
	}
	assertNoMarkers(t, logs.String())
}

func TestUnpairedBridgeWithoutTerminalNeverConnects(t *testing.T) {
	out := &bytes.Buffer{}
	q := &fakeQR{items: []whatsmeow.QRChannelItem{{Event: "code", Code: markerQR}, {Event: "success"}}}
	err := startSession(context.Background(), q, false, false, out)
	if !errors.Is(err, errPairingTerminal) {
		t.Fatalf("got %v, want errPairingTerminal", err)
	}
	if q.connects != 0 || q.qrRequests != 0 || out.Len() != 0 {
		t.Fatalf("no connection, no QR request and no output expected: %+v, %d bytes", q, out.Len())
	}
	q2 := &fakeQR{items: []whatsmeow.QRChannelItem{{Event: "code", Code: markerQR}, {Event: "success"}}}
	if err := startSession(context.Background(), q2, false, true, out); err != nil || q2.connects != 1 || out.Len() == 0 {
		t.Fatalf("unpaired with terminal must pair: %v %+v", err, q2)
	}
}

func TestConnectErrorOfPairedBridgeIsReported(t *testing.T) {
	q := &fakeQR{connectErr: whatsmeow.ErrNotConnected}
	if err := startSession(context.Background(), q, true, false, &bytes.Buffer{}); !errors.Is(err, whatsmeow.ErrNotConnected) {
		t.Fatalf("got %v", err)
	}
}

func TestWaitConnected(t *testing.T) {
	ch := make(chan struct{}, 1)
	ch <- struct{}{}
	if err := waitConnected(context.Background(), ch, func() bool { return false }, time.Second); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := waitConnected(context.Background(), make(chan struct{}), func() bool { return false }, 100*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("deadline: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitConnected(ctx, make(chan struct{}), func() bool { return false }, time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
}

// --- shutdown -------------------------------------------------------------------------------

type fakeSession struct{ disconnects, logouts int }

func (f *fakeSession) Disconnect()                      { f.disconnects++ }
func (f *fakeSession) Logout(ctx context.Context) error { f.logouts++; return nil }

func startTestServer(t *testing.T, handler http.HandlerFunc, ops context.Context) (*http.Server, string) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/policy", handler)
	srv := &http.Server{Handler: mux, BaseContext: func(net.Listener) context.Context { return ops }}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	return srv, "http://" + ln.Addr().String()
}

func TestGracefulShutdownNormal(t *testing.T) {
	ops, cancelOps := context.WithCancel(context.Background())
	srv, _ := startTestServer(t, func(w http.ResponseWriter, r *http.Request) {}, ops)
	session := &fakeSession{}
	closed := 0
	res := gracefulShutdown(srv, cancelOps, session, time.Second, func() error { closed++; return nil }, func() error { closed++; return nil })
	if res.Forced || session.disconnects != 1 || session.logouts != 0 || closed != 2 || ops.Err() == nil {
		t.Fatalf("unexpected result %+v disconnects=%d logouts=%d closed=%d", res, session.disconnects, session.logouts, closed)
	}
}

func TestGracefulShutdownWithRunningRequestIsBounded(t *testing.T) {
	ops, cancelOps := context.WithCancel(context.Background())
	started, aborted := make(chan struct{}), make(chan struct{})
	srv, url := startTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
			close(aborted)
		case <-time.After(30 * time.Second):
		}
	}, ops)
	go http.Get(url + "/api/policy")
	<-started
	session := &fakeSession{}
	res := gracefulShutdown(srv, cancelOps, session, 200*time.Millisecond)
	if !res.Forced || res.Duration > 2*time.Second {
		t.Fatalf("shutdown not bounded: %+v", res)
	}
	select {
	case <-aborted:
	case <-time.After(2 * time.Second):
		t.Fatal("running operation was not cancelled")
	}
	if session.disconnects != 1 || session.logouts != 0 {
		t.Fatalf("disconnects=%d logouts=%d", session.disconnects, session.logouts)
	}
}

func TestNoLogoutInBridgeCode(t *testing.T) {
	for _, file := range goSources(t) {
		data, _ := os.ReadFile(file)
		if strings.Contains(string(data), ".Logout(") {
			t.Errorf("%s calls Logout; a normal shutdown must keep the linked device", file)
		}
	}
}
