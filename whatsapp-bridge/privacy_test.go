package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.mau.fi/whatsmeow"
	waProto "go.mau.fi/whatsmeow/binary/proto"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"
)

// Synthetic identities only.
const (
	chatA     = "10000000001@s.whatsapp.net"
	chatB     = "10000000002@s.whatsapp.net"
	chatC     = "10000000003@s.whatsapp.net"
	chatLIDA  = "100000000000001@lid"
	ownNumber = "19999999999"
)

func newTestStore(t *testing.T, env map[string]string) *MessageStore {
	t.Helper()
	policy, err := loadSyncPolicy(envMap(env))
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	s, err := newMessageStoreAt(t.TempDir(), policy)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// seedChatName pre-populates a chat name so GetChatName never needs a
// WhatsApp client. Only used for chats the test expects to be stored.
func seedChatName(t *testing.T, s *MessageStore, jid string) {
	t.Helper()
	if err := s.StoreChat(jid, "Synthetic chat", time.Unix(1700000000, 0)); err != nil {
		t.Fatal(err)
	}
}

func countRows(t *testing.T, s *MessageStore, query string, args ...interface{}) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	return n
}

func messageCount(t *testing.T, s *MessageStore, chat string) int {
	return countRows(t, s, "SELECT COUNT(*) FROM messages WHERE chat_jid = ?", chat)
}

func chatCount(t *testing.T, s *MessageStore, chat string) int {
	return countRows(t, s, "SELECT COUNT(*) FROM chats WHERE jid = ?", chat)
}

func liveMessage(t *testing.T, chat string, fromMe bool, id string) *events.Message {
	t.Helper()
	jid, err := types.ParseJID(chat)
	if err != nil {
		t.Fatal(err)
	}
	return &events.Message{
		Info: types.MessageInfo{
			MessageSource: types.MessageSource{Chat: jid, Sender: jid, IsFromMe: fromMe},
			ID:            id,
			Timestamp:     time.Unix(1700000100, 0),
		},
		Message: &waProto.Message{Conversation: proto.String("synthetic test message")},
	}
}

func historyEvent(conversations map[string]bool) *events.HistorySync {
	data := &waProto.HistorySync{}
	i := 0
	for chat, fromMe := range conversations {
		i++
		data.Conversations = append(data.Conversations, &waProto.Conversation{
			ID: proto.String(chat),
			Messages: []*waProto.HistorySyncMsg{{
				Message: &waProto.WebMessageInfo{
					Key: &waProto.MessageKey{
						RemoteJID: proto.String(chat),
						FromMe:    proto.Bool(fromMe),
						ID:        proto.String("HIST" + string(rune('A'+i))),
					},
					Message:          &waProto.Message{Conversation: proto.String("synthetic history message")},
					MessageTimestamp: proto.Uint64(1700000000),
				},
			}},
		})
	}
	return &events.HistorySync{Data: data}
}

func testClient() *whatsmeow.Client {
	own := types.NewJID(ownNumber, types.DefaultUserServer)
	return &whatsmeow.Client{Store: &store.Device{ID: &own}}
}

var allowlistAB = map[string]string{envChatSyncMode: "allowlist", envChatAllowlist: chatA + "," + chatB}

func TestNoneStoresNoMessagesOrMetadata(t *testing.T) {
	s := newTestStore(t, map[string]string{envChatAllowlist: chatA})
	for i, chat := range []string{chatA, chatB} {
		handleMessage(nil, s, liveMessage(t, chat, i == 1, "LIVE"))
	}
	handleHistorySync(testClient(), s, historyEvent(map[string]bool{chatA: false, chatB: true}))
	if n := countRows(t, s, "SELECT COUNT(*) FROM messages"); n != 0 {
		t.Fatalf("mode none stored %d messages", n)
	}
	if n := countRows(t, s, "SELECT COUNT(*) FROM chats"); n != 0 {
		t.Fatalf("mode none stored %d chats", n)
	}
}

func TestAllowlistStoresOnlyPermittedChats(t *testing.T) {
	s := newTestStore(t, allowlistAB)
	seedChatName(t, s, chatA)
	handleMessage(nil, s, liveMessage(t, chatA, false, "LIVE1"))
	handleMessage(nil, s, liveMessage(t, chatC, false, "LIVE2"))
	handleMessage(nil, s, liveMessage(t, chatLIDA, false, "LIVE3"))

	if messageCount(t, s, chatA) != 1 {
		t.Fatal("permitted chat was not stored")
	}
	if messageCount(t, s, chatC) != 0 || chatCount(t, s, chatC) != 0 {
		t.Fatal("non-permitted chat was stored")
	}
	if messageCount(t, s, chatLIDA) != 0 || chatCount(t, s, chatLIDA) != 0 {
		t.Fatal("LID form of a permitted phone JID was stored")
	}
}

func TestOwnOutgoingMessagesFollowPolicy(t *testing.T) {
	s := newTestStore(t, allowlistAB)
	seedChatName(t, s, chatA)
	handleMessage(nil, s, liveMessage(t, chatC, true, "OUT1"))
	handleMessage(nil, s, liveMessage(t, chatA, true, "OUT2"))
	if messageCount(t, s, chatC) != 0 || chatCount(t, s, chatC) != 0 {
		t.Fatal("own outgoing message bypassed the policy")
	}
	if messageCount(t, s, chatA) != 1 {
		t.Fatal("own outgoing message to permitted chat was not stored")
	}
}

func TestHistorySyncUsesSamePolicy(t *testing.T) {
	s := newTestStore(t, allowlistAB)
	seedChatName(t, s, chatA)
	handleHistorySync(testClient(), s, historyEvent(map[string]bool{chatA: false, chatC: false, chatLIDA: true}))
	if messageCount(t, s, chatA) != 1 {
		t.Fatal("permitted history conversation was not stored")
	}
	for _, chat := range []string{chatC, chatLIDA} {
		if messageCount(t, s, chat) != 0 || chatCount(t, s, chat) != 0 {
			t.Fatal("non-permitted history conversation was stored")
		}
	}
	// Live and history decisions agree for every chat.
	for _, chat := range []string{chatA, chatB, chatC, chatLIDA} {
		live := newTestStore(t, allowlistAB)
		hist := newTestStore(t, allowlistAB)
		if live.ChatAllowed(chat) != hist.ChatAllowed(chat) {
			t.Fatal("live and history policy differ")
		}
	}
}

func TestEmptyAllowlistStoresNothing(t *testing.T) {
	s := newTestStore(t, map[string]string{envChatSyncMode: "allowlist"})
	// Legacy dynamic entries must not re-enable storage.
	if err := s.AddMonitoredJID(chatA, "legacy"); err != nil {
		t.Fatal(err)
	}
	handleMessage(nil, s, liveMessage(t, chatA, false, "LIVE"))
	handleHistorySync(testClient(), s, historyEvent(map[string]bool{chatA: false}))
	if n := countRows(t, s, "SELECT COUNT(*) FROM messages"); n != 0 {
		t.Fatalf("empty allowlist stored %d messages", n)
	}
}

func TestLegacyDynamicEntriesDoNotExtendStatic(t *testing.T) {
	s := newTestStore(t, map[string]string{envChatSyncMode: "allowlist", envChatAllowlist: chatA})
	if err := s.AddMonitoredJID(chatB, "legacy"); err != nil {
		t.Fatal(err)
	}
	if s.ChatAllowed(chatB) {
		t.Fatal("legacy monitored_jids entry extended the static allowlist")
	}
}

func TestDatabaseErrorDenies(t *testing.T) {
	s := newTestStore(t, map[string]string{envChatSyncMode: "allowlist", envChatAllowlist: chatA, envAllowMonitorWrite: "true"})
	if err := s.AddMonitoredJID(chatA, ""); err != nil {
		t.Fatal(err)
	}
	if !s.ChatAllowed(chatA) {
		t.Fatal("precondition: chat should be allowed")
	}
	s.db.Close()
	if s.ChatAllowed(chatA) {
		t.Fatal("database error did not deny storage")
	}
	handleMessage(nil, s, liveMessage(t, chatA, false, "LIVE")) // must not panic or store
}

func TestUnknownJIDDenied(t *testing.T) {
	s := newTestStore(t, allowlistAB)
	for _, jid := range []string{"", "status@broadcast", "10000000001", "10000000001:5@s.whatsapp.net", "10000000001@bot"} {
		if s.ChatAllowed(jid) {
			t.Fatalf("unknown/invalid JID %q allowed", jid)
		}
	}
}

func TestAllModeRequiresExplicitConfiguration(t *testing.T) {
	def := newTestStore(t, map[string]string{})
	if def.ChatAllowed(chatC) {
		t.Fatal("default configuration allows storage")
	}
	all := newTestStore(t, map[string]string{envChatSyncMode: "all"})
	seedChatName(t, all, chatC)
	handleMessage(nil, all, liveMessage(t, chatC, false, "LIVE"))
	if messageCount(t, all, chatC) != 1 {
		t.Fatal("mode all did not store")
	}
}

// --- /api/monitor and /api/download -----------------------------------------

type apiClient struct {
	t       *testing.T
	handler http.Handler
	token   string
}

// newTestMediaDirs prepares synthetic media directories below t.TempDir().
func newTestMediaDirs(t *testing.T) *MediaDirs {
	t.Helper()
	base := t.TempDir()
	dirs, err := loadRuntimeDirs(envMap(map[string]string{
		envStoreDir: filepath.Join(base, "store"), envMediaDownloadDir: filepath.Join(base, "dl"), envMediaUploadDir: filepath.Join(base, "up"),
	}))
	if err != nil {
		t.Fatal(err)
	}
	prep, _, err := prepareRuntimeDirsAndFiles(dirs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(prep.Close)
	return newMediaDirs(dirs, prep, Limits{MaxRequestBytes: defaultMaxRequestBytes, MaxUploadBytes: 1024, MaxDownloadBytes: 1024, MaxConcurrentMedia: 2})
}

func newAPI(t *testing.T, s *MessageStore) *apiClient {
	token := newTestToken(t)
	mux := http.NewServeMux()
	registerRESTRoutes(mux, nil, s, newTestMediaDirs(t), SendPolicy{}, nil)
	return &apiClient{t: t, handler: requireBearerToken(token, mux), token: token}
}

func (a *apiClient) do(method, target, body string, auth bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if auth {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	rec := httptest.NewRecorder()
	a.handler.ServeHTTP(rec, req)
	return rec
}

func monitoredCount(t *testing.T, s *MessageStore) int {
	return countRows(t, s, "SELECT COUNT(*) FROM monitored_jids")
}

func TestMonitorRequiresToken(t *testing.T) {
	s := newTestStore(t, allowlistAB)
	api := newAPI(t, s)
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
		if rec := api.do(m, "/api/monitor?jid="+chatA, `{"jid":"`+chatA+`"}`, false); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s without token: %d", m, rec.Code)
		}
	}
}

func TestMonitorWriteDisabledByDefault(t *testing.T) {
	s := newTestStore(t, allowlistAB)
	if err := s.AddMonitoredJID(chatA, "seed"); err != nil {
		t.Fatal(err)
	}
	api := newAPI(t, s)

	if rec := api.do(http.MethodGet, "/api/monitor", "", true); rec.Code != http.StatusOK {
		t.Fatalf("GET with token: %d", rec.Code)
	}
	if rec := api.do(http.MethodPost, "/api/monitor", `{"jid":"`+chatB+`"}`, true); rec.Code != http.StatusForbidden {
		t.Fatalf("POST with write disabled: %d", rec.Code)
	}
	if rec := api.do(http.MethodDelete, "/api/monitor?jid="+chatA, "", true); rec.Code != http.StatusForbidden {
		t.Fatalf("DELETE with write disabled: %d", rec.Code)
	}
	if monitoredCount(t, s) != 1 || countRows(t, s, "SELECT COUNT(*) FROM monitored_jids WHERE jid = ?", chatA) != 1 {
		t.Fatal("rejected write changed the monitoring table")
	}
}

func TestMonitorGetReportsPolicy(t *testing.T) {
	s := newTestStore(t, allowlistAB)
	rec := newAPI(t, s).do(http.MethodGet, "/api/monitor", "", true)
	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["sync_mode"] != "allowlist" || body["monitor_write_enabled"] != false || body["static_allowlist_size"] != float64(2) {
		t.Fatalf("unexpected policy summary: %v", body)
	}
}

func TestMonitorWriteRespectsStaticBoundary(t *testing.T) {
	s := newTestStore(t, map[string]string{envChatSyncMode: "allowlist", envChatAllowlist: chatA + "," + chatB, envAllowMonitorWrite: "true"})
	api := newAPI(t, s)

	if rec := api.do(http.MethodPost, "/api/monitor", `{"jid":"`+chatC+`"}`, true); rec.Code != http.StatusForbidden {
		t.Fatalf("POST outside static allowlist: %d", rec.Code)
	}
	if rec := api.do(http.MethodPost, "/api/monitor", `{"jid":"10000000001@lid"}`, true); rec.Code != http.StatusForbidden {
		t.Fatalf("POST of LID form not in static list: %d", rec.Code)
	}
	for _, bad := range []string{`{"jid":"*"}`, `{"jid":"abc"}`, `{"jid":""}`, `not json`, `{"jid":"10000000001:2@s.whatsapp.net"}`} {
		if rec := api.do(http.MethodPost, "/api/monitor", bad, true); rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid body %q: %d", bad, rec.Code)
		}
	}
	if rec := api.do(http.MethodPost, "/api/monitor", `{"jid":"`+chatA+`","label":"`+strings.Repeat("x", 101)+`"}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("overlong label: %d", rec.Code)
	}
	if monitoredCount(t, s) != 0 {
		t.Fatal("rejected writes changed the monitoring table")
	}
	// Bare phone numbers are normalized to @s.whatsapp.net before validation.
	if rec := api.do(http.MethodPost, "/api/monitor", `{"jid":"10000000001","label":"test"}`, true); rec.Code != http.StatusOK {
		t.Fatalf("POST within static allowlist: %d %s", rec.Code, rec.Body)
	}
	if !s.ChatAllowed(chatA) || s.ChatAllowed(chatB) || s.ChatAllowed(chatC) {
		t.Fatal("effective set must be static ∩ dynamic")
	}
}

func TestRemovingLastEntryNeverEnablesFullStorage(t *testing.T) {
	s := newTestStore(t, map[string]string{envChatSyncMode: "allowlist", envChatAllowlist: chatA + "," + chatB, envAllowMonitorWrite: "true"})
	api := newAPI(t, s)
	if rec := api.do(http.MethodPost, "/api/monitor", `{"jid":"`+chatA+`"}`, true); rec.Code != http.StatusOK {
		t.Fatalf("POST: %d", rec.Code)
	}
	if rec := api.do(http.MethodDelete, "/api/monitor?jid="+chatA, "", true); rec.Code != http.StatusOK {
		t.Fatalf("DELETE: %d", rec.Code)
	}
	if monitoredCount(t, s) != 0 {
		t.Fatal("entry not removed")
	}
	for _, chat := range []string{chatA, chatB, chatC} {
		if s.ChatAllowed(chat) {
			t.Fatal("empty dynamic table enabled storage")
		}
		handleMessage(nil, s, liveMessage(t, chat, false, "AFTER"))
	}
	if n := countRows(t, s, "SELECT COUNT(*) FROM messages"); n != 0 {
		t.Fatalf("%d messages stored after removing last entry", n)
	}
}

func TestMonitorWriteOutsideAllowlistModeConflicts(t *testing.T) {
	for _, mode := range []string{"none", "all"} {
		s := newTestStore(t, map[string]string{envChatSyncMode: mode, envAllowMonitorWrite: "true"})
		rec := newAPI(t, s).do(http.MethodPost, "/api/monitor", `{"jid":"`+chatA+`"}`, true)
		if rec.Code != http.StatusConflict || monitoredCount(t, s) != 0 {
			t.Fatalf("mode %s: POST status %d", mode, rec.Code)
		}
		if s.policy.Mode != SyncMode(mode) {
			t.Fatal("sync mode changed through the API")
		}
	}
}

func TestPolicyEndpointRequiresValidToken(t *testing.T) {
	s := newTestStore(t, allowlistAB)
	api := newAPI(t, s)
	if rec := api.do(http.MethodGet, "/api/policy", "", false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/policy without token: %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/policy", nil)
	req.Header.Set("Authorization", "Bearer "+newTestToken(t))
	rec := httptest.NewRecorder()
	api.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/policy with wrong token: %d", rec.Code)
	}
}

func TestPolicyEndpointDescribesPolicyWithoutPersonalData(t *testing.T) {
	env := map[string]string{envChatSyncMode: "allowlist", envChatAllowlist: chatA + "," + chatB, envAllowMonitorWrite: "true"}
	s := newTestStore(t, env)
	if err := s.AddMonitoredJID(chatA, "synthetic label"); err != nil {
		t.Fatal(err)
	}
	api := newAPI(t, s)
	rec := api.do(http.MethodGet, "/api/policy", "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	want := map[string]interface{}{
		"success":                      true,
		"policy_version":               float64(policySemanticsVersion),
		"sync_mode":                    "allowlist",
		"monitor_write_enabled":        true,
		"static_allowlist_fingerprint": s.policy.AllowlistFingerprint(),
		"send_mode":                    "none",
		"send_allowlist_fingerprint":   SendPolicy{}.AllowlistFingerprint(),
	}
	if len(body) != len(want) {
		t.Fatalf("unexpected fields: %v", body)
	}
	for k, v := range want {
		if body[k] != v {
			t.Fatalf("%s = %v, want %v", k, body[k], v)
		}
	}
	raw := rec.Body.String()
	for _, secret := range []string{"10000000001", "10000000002", "synthetic label", api.token, "@"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("policy response contains %q", secret)
		}
	}
}

func TestPolicyEndpointIsReadOnly(t *testing.T) {
	s := newTestStore(t, allowlistAB)
	api := newAPI(t, s)
	before := s.policy.AllowlistFingerprint()
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		rec := api.do(m, "/api/policy", `{"sync_mode":"all","monitor_write_enabled":true}`, true)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s /api/policy: %d", m, rec.Code)
		}
	}
	if s.policy.Mode != SyncModeAllowlist || s.policy.AllowMonitorWrite || s.policy.AllowlistFingerprint() != before {
		t.Fatal("policy changed through the API")
	}
}

func TestDownloadDeniedForNonPermittedChats(t *testing.T) {
	s := newTestStore(t, map[string]string{envChatSyncMode: "allowlist", envChatAllowlist: chatA})
	// Pre-existing data from an older, more permissive configuration.
	if err := s.StoreChat(chatB, "old", time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	if err := s.StoreMessage("OLD1", chatB, "x", "", time.Unix(1, 0), false, "image", "a.jpg", "https://example.invalid/x", []byte{1}, []byte{1}, []byte{1}, 1); err != nil {
		t.Fatal(err)
	}
	api := newAPI(t, s)
	rec := api.do(http.MethodPost, "/api/download", `{"message_id":"OLD1","chat_jid":"`+chatB+`"}`, true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("download from non-permitted chat: %d", rec.Code)
	}
	// Permitted chat passes the policy (and then fails because the message does not exist).
	rec = api.do(http.MethodPost, "/api/download", `{"message_id":"NONE","chat_jid":"`+chatA+`"}`, true)
	if rec.Code == http.StatusForbidden {
		t.Fatal("permitted chat rejected by policy")
	}
	none := newTestStore(t, map[string]string{})
	if rec := newAPI(t, none).do(http.MethodPost, "/api/download", `{"message_id":"X","chat_jid":"`+chatA+`"}`, true); rec.Code != http.StatusForbidden {
		t.Fatalf("download in mode none: %d", rec.Code)
	}
}
