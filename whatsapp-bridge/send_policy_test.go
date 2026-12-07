package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.mau.fi/whatsmeow/types"
)

// Synthetic recipients only.
const (
	sendPhone      = "10000000021"
	sendPhoneJID   = "10000000021@s.whatsapp.net"
	sendOtherPhone = "10000000022"
	sendLID        = "100000000000021@lid"
	sendGroup      = "120000000000000021@g.us"
)

func mustSendPolicy(t *testing.T, env map[string]string) SendPolicy {
	t.Helper()
	p, err := loadSendPolicy(envMap(env))
	if err != nil {
		t.Fatalf("send policy: %v", err)
	}
	return p
}

func mustRecipient(t *testing.T, raw string) types.JID {
	t.Helper()
	jid, err := normalizeRecipient(raw)
	if err != nil {
		t.Fatalf("recipient %q: %v", raw, err)
	}
	return jid
}

// --- configuration ---

func TestSendModeDefaultsToNone(t *testing.T) {
	p := mustSendPolicy(t, map[string]string{})
	if p.Mode != SendModeNone || p.EffectiveMode() != SendModeNone || p.AllowlistCount() != 0 {
		t.Fatalf("default send policy is not none: %+v", p)
	}
	if (SendPolicy{}).Decide(mustRecipient(t, sendPhone)) != sendDeniedDisabled {
		t.Fatal("zero value must deny")
	}
	cfg, err := loadConfig(envMap(map[string]string{envBridgeToken: newTestToken(t)}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Send.EffectiveMode() != SendModeNone {
		t.Fatalf("default config send mode %q", cfg.Send.Mode)
	}
}

func TestSendModeValues(t *testing.T) {
	if p := mustSendPolicy(t, map[string]string{envSendMode: "allowlist", envSendAllowlist: sendPhone}); p.Mode != SendModeAllowlist || p.AllowlistCount() != 1 {
		t.Fatalf("allowlist: %+v", p)
	}
	if p := mustSendPolicy(t, map[string]string{envSendMode: "all"}); p.Mode != SendModeAll {
		t.Fatalf("all: %+v", p)
	}
	for _, raw := range []string{"ALL", "All", " none", "none ", "*", "true", "1", "allow", "allowlist,all", "everyone"} {
		if _, err := loadSendPolicy(envMap(map[string]string{envSendMode: raw})); err == nil {
			t.Errorf("mode %q accepted", raw)
		}
	}
}

func TestEmptySendAllowlistDeniesEverything(t *testing.T) {
	for _, list := range []string{"", " ", " \t "} {
		p := mustSendPolicy(t, map[string]string{envSendMode: "allowlist", envSendAllowlist: list})
		for _, r := range []string{sendPhone, sendLID, sendGroup} {
			if p.Decide(mustRecipient(t, r)) != sendDeniedNotAllowed {
				t.Fatalf("empty allowlist %q allowed a recipient", list)
			}
		}
	}
}

func TestSendAllowlistDuplicatesAreMerged(t *testing.T) {
	p := mustSendPolicy(t, map[string]string{envSendMode: "allowlist",
		envSendAllowlist: sendPhone + ", +" + sendPhone + "," + sendPhoneJID + " , " + sendPhone})
	if p.AllowlistCount() != 1 {
		t.Fatalf("duplicates not merged: %d entries", p.AllowlistCount())
	}
	single := mustSendPolicy(t, map[string]string{envSendMode: "allowlist", envSendAllowlist: sendPhoneJID})
	if p.AllowlistFingerprint() != single.AllowlistFingerprint() {
		t.Fatal("equivalent lists must have the same fingerprint")
	}
}

func TestInvalidSendAllowlistEntriesFailWithoutEchoingValues(t *testing.T) {
	for _, list := range []string{
		sendPhone + ",,", sendPhone + ",", "," + sendPhone, sendPhone + ",*", sendPhone + ",0791234567",
		sendPhone + ",status@broadcast", sendPhone + ",10000000023@newsletter", sendPhone + ",10000000023:1@s.whatsapp.net",
		sendPhone + ",100 00000023", sendPhone + ",10000000023\n",
	} {
		_, err := loadSendPolicy(envMap(map[string]string{envSendMode: "allowlist", envSendAllowlist: list}))
		if err == nil {
			t.Errorf("invalid list accepted: %q", list)
			continue
		}
		msg := err.Error()
		if !strings.Contains(msg, envSendAllowlist) || !strings.Contains(msg, "entry #") {
			t.Errorf("error does not name the variable and entry: %s", msg)
		}
		for _, leak := range []string{sendPhone, "0791234567", "10000000023", "broadcast", "newsletter"} {
			if strings.Contains(msg, leak) {
				t.Errorf("error echoes a recipient: %s", msg)
			}
		}
	}
}

func TestContradictorySendConfigurations(t *testing.T) {
	for _, env := range []map[string]string{
		{envSendMode: "all", envSendAllowlist: sendPhone},
		{envSendMode: "none", envSendAllowlist: sendPhone},
		{envSendAllowlist: sendPhone}, // unset mode means none
	} {
		_, err := loadSendPolicy(envMap(env))
		if err == nil {
			t.Errorf("contradictory configuration accepted: %v", env)
		} else if strings.Contains(err.Error(), sendPhone) {
			t.Errorf("error echoes a recipient: %v", err)
		}
	}
}

func TestSendModeAllRequiresLoopback(t *testing.T) {
	token := newTestToken(t)
	for _, host := range []string{"0.0.0.0", "192.0.2.10", "::", "bridge.example.org"} {
		_, err := loadConfig(envMap(map[string]string{envBridgeToken: token, envBridgeHost: host, envSendMode: "all"}))
		if err == nil || !strings.Contains(err.Error(), envSendMode) {
			t.Errorf("all accepted on %s: %v", host, err)
		}
	}
	for _, host := range []string{"127.0.0.1", "::1", "localhost"} {
		if _, err := loadConfig(envMap(map[string]string{envBridgeToken: token, envBridgeHost: host, envSendMode: "all"})); err != nil {
			t.Errorf("all rejected on loopback %s: %v", host, err)
		}
	}
	// allowlist is not restricted to loopback
	if _, err := loadConfig(envMap(map[string]string{envBridgeToken: token, envBridgeHost: "0.0.0.0", envSendMode: "allowlist"})); err != nil {
		t.Errorf("allowlist rejected on non-loopback: %v", err)
	}
}

func TestInvalidSendConfigFailsConfigLoad(t *testing.T) {
	_, err := loadConfig(envMap(map[string]string{envBridgeToken: newTestToken(t), envSendMode: "allowlist", envSendAllowlist: "nope"}))
	if err == nil {
		t.Fatal("invalid send allowlist accepted by loadConfig")
	}
}

func TestConfigStringHasNoRecipients(t *testing.T) {
	cfg, err := loadConfig(envMap(map[string]string{envBridgeToken: newTestToken(t), envSendMode: "allowlist", envSendAllowlist: sendPhone + "," + sendGroup}))
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.String()
	if strings.Contains(s, sendPhone) || strings.Contains(s, "120000000000000021") || !strings.Contains(s, "SendAllowlist:2 entries") {
		t.Fatalf("config string: %s", s)
	}
}

// --- normalization ---

func TestNormalizeRecipient(t *testing.T) {
	valid := map[string]string{
		sendPhone:                     sendPhoneJID,
		"+" + sendPhone:               sendPhoneJID,
		sendPhoneJID:                  sendPhoneJID,
		"4179000000":                  "4179000000@s.whatsapp.net",
		"123456789012345":             "123456789012345@s.whatsapp.net", // 15 digits (E.164 maximum)
		"1234567":                     "1234567@s.whatsapp.net",
		sendLID:                       sendLID,
		sendGroup:                     sendGroup,
		"10000000021-1500000000@g.us": "10000000021-1500000000@g.us",
	}
	for raw, want := range valid {
		got, err := normalizeRecipient(raw)
		if err != nil || got.String() != want {
			t.Errorf("%q -> %q, %v; want %q", raw, got.String(), err, want)
		}
	}
	invalid := []string{
		"", "+", "++" + sendPhone, "+" + sendPhoneJID, "0791234567", "00" + sendPhone, "0" + sendPhone + "@s.whatsapp.net",
		"123456", "1234567890123456", // too short / longer than E.164
		" " + sendPhone, sendPhone + " ", "100 00000021", "10000\t000021", sendPhone + "\n", "\x00" + sendPhone, sendPhone + "\u200b",
		"١٠٠٠٠٠٠٠٠٢١", // non-ASCII digits
		"*", sendPhone + "*", "*@s.whatsapp.net", "?@g.us",
		"10000000021:1@s.whatsapp.net", "10000000021:0@s.whatsapp.net", "10000000021.0:1@s.whatsapp.net", "100000000000021:2@lid",
		"status@broadcast", sendPhone + "@broadcast", "120000000000000021@newsletter", sendPhone + "@bot",
		sendPhone + "@c.us", sendPhone + "@S.WHATSAPP.NET", sendPhone + "@hosted", sendPhone + "@example.org", "@s.whatsapp.net",
		"abc@lid", "0100000000021@lid", "abc@g.us", "1-2-3@g.us", sendPhone + "@s.whatsapp.net@g.us",
		"abc", "+abc", "-" + sendPhone,
	}
	for _, raw := range invalid {
		if jid, err := normalizeRecipient(raw); err == nil {
			t.Errorf("%q accepted as %q", raw, jid.String())
		} else if len(raw) >= 5 && strings.Contains(err.Error(), raw) {
			t.Errorf("error echoes the input: %v", err)
		}
	}
}

func TestSendAllowlistFingerprintVector(t *testing.T) {
	p := mustSendPolicy(t, map[string]string{envSendMode: "allowlist", envSendAllowlist: sendGroup + "," + sendPhone + "," + sendLID})
	sum := sha256.Sum256([]byte("whatsapp-mcp/send-allowlist/v1\n" + sendLID + "\n" + sendPhoneJID + "\n" + sendGroup))
	if got, want := p.AllowlistFingerprint(), "sha256:"+hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("fingerprint %s, want %s", got, want)
	}
	// Distinct domain: the same JIDs give a different chat allowlist fingerprint.
	chat, err := loadSyncPolicy(envMap(map[string]string{envChatSyncMode: "allowlist", envChatAllowlist: sendGroup + "," + sendPhoneJID + "," + sendLID}))
	if err != nil {
		t.Fatal(err)
	}
	if chat.AllowlistFingerprint() == p.AllowlistFingerprint() {
		t.Fatal("send and chat allowlist fingerprints must not collide")
	}
	if (SendPolicy{}).AllowlistFingerprint() == p.AllowlistFingerprint() {
		t.Fatal("empty and non-empty lists must differ")
	}
}

// --- policy decisions ---

func TestSendPolicyDecisions(t *testing.T) {
	none := mustSendPolicy(t, map[string]string{envSendMode: "none"})
	all := mustSendPolicy(t, map[string]string{envSendMode: "all"})
	list := mustSendPolicy(t, map[string]string{envSendMode: "allowlist", envSendAllowlist: sendPhone})
	for _, r := range []string{sendPhone, sendOtherPhone, sendLID, sendGroup} {
		if none.Decide(mustRecipient(t, r)) != sendDeniedDisabled {
			t.Errorf("none allowed %s", r)
		}
		if all.Decide(mustRecipient(t, r)) != "" {
			t.Errorf("all denied %s", r)
		}
	}
	if list.Decide(mustRecipient(t, sendPhone)) != "" || list.Decide(mustRecipient(t, sendPhoneJID)) != "" || list.Decide(mustRecipient(t, "+"+sendPhone)) != "" {
		t.Error("listed recipient denied")
	}
	if list.Decide(mustRecipient(t, sendOtherPhone)) != sendDeniedNotAllowed {
		t.Error("unlisted recipient allowed")
	}
}

func TestPhoneNumberDoesNotAuthorizeLIDOrGroup(t *testing.T) {
	// The LID and the group deliberately share digits with the listed number.
	list := mustSendPolicy(t, map[string]string{envSendMode: "allowlist", envSendAllowlist: sendPhone})
	for _, r := range []string{sendPhone + "@lid", sendPhone + "@g.us", sendLID, sendGroup} {
		if list.Decide(mustRecipient(t, r)) != sendDeniedNotAllowed {
			t.Errorf("phone number entry authorizes %s", r)
		}
	}
	lid := mustSendPolicy(t, map[string]string{envSendMode: "allowlist", envSendAllowlist: sendPhone + "@lid"})
	if lid.Decide(mustRecipient(t, sendPhone)) != sendDeniedNotAllowed {
		t.Error("LID entry authorizes the phone number")
	}
	group := mustSendPolicy(t, map[string]string{envSendMode: "allowlist", envSendAllowlist: sendGroup})
	if group.Decide(mustRecipient(t, sendGroup)) != "" || group.Decide(mustRecipient(t, sendPhone)) != sendDeniedNotAllowed {
		t.Error("group entry must authorize exactly the group")
	}
}

func TestChatAndSendAllowlistsAreIndependent(t *testing.T) {
	token := newTestToken(t)
	// Chat allowlist does not authorize sending.
	cfg, err := loadConfig(envMap(map[string]string{envBridgeToken: token,
		envChatSyncMode: "allowlist", envChatAllowlist: sendPhoneJID + "," + sendGroup, envSendMode: "allowlist"}))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{sendPhoneJID, sendGroup} {
		if cfg.Send.Decide(mustRecipient(t, r)) == "" {
			t.Errorf("chat allowlist entry %s authorizes sending", r)
		}
	}
	// Send allowlist does not authorize storing or reading.
	cfg, err = loadConfig(envMap(map[string]string{envBridgeToken: token,
		envChatSyncMode: "allowlist", envSendMode: "allowlist", envSendAllowlist: sendPhoneJID + "," + sendGroup}))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{sendPhoneJID, sendGroup} {
		if cfg.Policy.Allows(r, nil) || cfg.Policy.InStaticAllowlist(r) {
			t.Errorf("send allowlist entry %s authorizes reading", r)
		}
	}
	s := newTestStore(t, map[string]string{envChatSyncMode: "allowlist"})
	if s.ChatAllowed(sendPhoneJID) {
		t.Error("message store allows a chat that is only in the send allowlist")
	}
}

// --- REST enforcement ---

type fakeSendDeps struct {
	acquired, reads, sends int
	lastTo                 types.JID
	lastReq                SendMessageRequest
}

func (f *fakeSendDeps) deps(policy SendPolicy) sendDeps {
	return sendDeps{
		policy:  policy,
		acquire: func() bool { f.acquired++; return true },
		release: func() {},
		readUpload: func(string) (*UploadedMedia, error) {
			f.reads++
			return &UploadedMedia{Name: "synthetic.jpg", Data: []byte("x")}, nil
		},
		send: func(_ context.Context, to types.JID, req SendMessageRequest, _ *UploadedMedia) (sendOutcome, string) {
			f.sends++
			f.lastTo, f.lastReq = to, req
			return sendSent, "Message sent"
		},
	}
}

func sendAPI(t *testing.T, policy SendPolicy, f *fakeSendDeps) (http.Handler, string) {
	t.Helper()
	token := newTestToken(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/send", sendHandler(f.deps(policy)))
	mux.HandleFunc("/api/send/check", sendCheckHandler(policy))
	return newRESTServer(Config{Token: token}, mux).Handler, token
}

func doSend(h http.Handler, token, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeSendResponse(t *testing.T, rec *httptest.ResponseRecorder) SendMessageResponse {
	t.Helper()
	var body SendMessageResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response is not JSON: %s", rec.Body)
	}
	return body
}

func TestSendAuthenticationComesFirst(t *testing.T) {
	f := &fakeSendDeps{}
	h, token := sendAPI(t, SendPolicy{Mode: SendModeAll}, f)
	for _, auth := range []string{"", "wrong"} {
		tok := ""
		if auth == "wrong" {
			tok = newTestToken(t)
		}
		for _, path := range []string{"/api/send", "/api/send/check"} {
			rec := doSend(h, tok, path, `{"recipient":"`+sendPhone+`","message":"x","media_path":"a.jpg"}`)
			assertUnauthorized(t, rec, token)
		}
	}
	if f.acquired+f.reads+f.sends != 0 {
		t.Fatal("unauthenticated request reached the send handler")
	}
}

func TestDeniedSendHasNoSideEffectsAndNoPersonalData(t *testing.T) {
	cases := []struct {
		name   string
		policy SendPolicy
		reason string
	}{
		{"none", mustSendPolicy(t, map[string]string{}), sendDeniedDisabled},
		{"empty allowlist", mustSendPolicy(t, map[string]string{envSendMode: "allowlist"}), sendDeniedNotAllowed},
		{"other recipient", mustSendPolicy(t, map[string]string{envSendMode: "allowlist", envSendAllowlist: sendOtherPhone}), sendDeniedNotAllowed},
	}
	bodies := []string{
		`{"recipient":"` + sendPhone + `","message":"SYNTHETIC-TEXT"}`,
		`{"recipient":"` + sendPhone + `","media_path":"synthetic-private.jpg"}`,
		`{"recipient":"` + sendPhone + `","media_path":"voice.ogg","message":"SYNTHETIC-TEXT"}`,
	}
	for _, c := range cases {
		for _, body := range bodies {
			logs := captureLogs(t, slog.LevelDebug, false)
			f := &fakeSendDeps{}
			h, token := sendAPI(t, c.policy, f)
			rec := doSend(h, token, "/api/send", body)
			resp := decodeSendResponse(t, rec)
			if rec.Code != http.StatusForbidden || resp.Status != "denied" || resp.Success || resp.Error != c.reason {
				t.Fatalf("%s: %d %+v", c.name, rec.Code, resp)
			}
			if f.acquired+f.reads+f.sends != 0 {
				t.Fatalf("%s: denied request acquired=%d reads=%d sends=%d", c.name, f.acquired, f.reads, f.sends)
			}
			out := rec.Body.String() + logs.String()
			for _, leak := range []string{sendPhone, sendOtherPhone, "SYNTHETIC-TEXT", "synthetic-private", "voice.ogg", token} {
				if strings.Contains(out, leak) {
					t.Fatalf("%s: response or log contains %q", c.name, leak)
				}
			}
			if !strings.Contains(logs.String(), "event=send_denied") || !strings.Contains(logs.String(), "reason="+c.reason) {
				t.Fatalf("%s: missing send_denied event: %s", c.name, logs)
			}
		}
	}
}

func TestInvalidRecipientIsBadRequestNotDenied(t *testing.T) {
	f := &fakeSendDeps{}
	h, token := sendAPI(t, SendPolicy{Mode: SendModeAll}, f)
	for _, r := range []string{"status@broadcast", "0791234567", "10000000021:1@s.whatsapp.net", "1000 0000021"} {
		rec := doSend(h, token, "/api/send", `{"recipient":"`+r+`","message":"x","media_path":"a.jpg"}`)
		resp := decodeSendResponse(t, rec)
		if rec.Code != http.StatusBadRequest || resp.Error != sendInvalidRecipient || resp.Status != "failed" {
			t.Errorf("%q: %d %+v", r, rec.Code, resp)
		}
		if strings.Contains(rec.Body.String(), r) {
			t.Errorf("response echoes the recipient")
		}
	}
	// Missing fields stay plain syntax errors.
	for _, body := range []string{`{"message":"x"}`, `{"recipient":"` + sendPhone + `"}`, `not json`} {
		if rec := doSend(h, token, "/api/send", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", body, rec.Code)
		}
	}
	if f.acquired+f.reads+f.sends != 0 {
		t.Fatal("invalid request reached media or WhatsApp")
	}
}

func TestAllowedSendUsesCanonicalRecipient(t *testing.T) {
	f := &fakeSendDeps{}
	policy := mustSendPolicy(t, map[string]string{envSendMode: "allowlist", envSendAllowlist: sendPhoneJID})
	h, token := sendAPI(t, policy, f)
	rec := doSend(h, token, "/api/send", `{"recipient":"+`+sendPhone+`","media_path":"a.jpg","message":"x"}`)
	if rec.Code != http.StatusOK || f.sends != 1 || f.reads != 1 || f.acquired != 1 {
		t.Fatalf("allowed send: %d sends=%d reads=%d", rec.Code, f.sends, f.reads)
	}
	if f.lastTo.String() != sendPhoneJID {
		t.Fatalf("sent to %q", f.lastTo.String())
	}
}

func TestReplyAndContextIDsCannotBypassRecipientCheck(t *testing.T) {
	f := &fakeSendDeps{}
	policy := mustSendPolicy(t, map[string]string{envSendMode: "allowlist", envSendAllowlist: sendPhone})
	h, token := sendAPI(t, policy, f)
	for _, body := range []string{
		`{"recipient":"` + sendOtherPhone + `","message":"x","reply_id":"opt","reply_type":"list","context_id":"` + sendPhoneJID + `"}`,
		`{"recipient":"` + sendOtherPhone + `","message":"x","reply_id":"` + sendPhone + `","context_id":"ABC"}`,
		`{"recipient":"` + sendOtherPhone + `","reply_id":"` + sendPhoneJID + `"}`,
	} {
		if rec := doSend(h, token, "/api/send", body); rec.Code != http.StatusForbidden {
			t.Errorf("%s: %d", body, rec.Code)
		}
	}
	if f.sends != 0 {
		t.Fatal("reply/context fields bypassed the recipient check")
	}
	// The send function receives the checked recipient, not a reply field.
	doSend(h, token, "/api/send", `{"recipient":"`+sendPhone+`","message":"x","reply_id":"opt","context_id":"ABC"}`)
	if f.sends != 1 || f.lastTo.String() != sendPhoneJID {
		t.Fatalf("sends=%d to=%q", f.sends, f.lastTo.String())
	}
}

func TestSendCheckEndpoint(t *testing.T) {
	f := &fakeSendDeps{}
	policy := mustSendPolicy(t, map[string]string{envSendMode: "allowlist", envSendAllowlist: sendPhone})
	h, token := sendAPI(t, policy, f)
	if rec := doSend(h, token, "/api/send/check", `{"recipient":"`+sendPhone+`"}`); rec.Code != http.StatusOK || decodeSendResponse(t, rec).Status != "allowed" {
		t.Fatalf("allowed check: %d %s", rec.Code, rec.Body)
	}
	if rec := doSend(h, token, "/api/send/check", `{"recipient":"`+sendOtherPhone+`"}`); rec.Code != http.StatusForbidden || decodeSendResponse(t, rec).Error != sendDeniedNotAllowed {
		t.Fatalf("denied check: %d %s", rec.Code, rec.Body)
	}
	if rec := doSend(h, token, "/api/send/check", `{"recipient":"status@broadcast"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid check: %d", rec.Code)
	}
	h2, token2 := sendAPI(t, SendPolicy{}, f)
	if rec := doSend(h2, token2, "/api/send/check", `{"recipient":"`+sendPhone+`"}`); rec.Code != http.StatusForbidden || decodeSendResponse(t, rec).Error != sendDeniedDisabled {
		t.Fatalf("none check: %d %s", rec.Code, rec.Body)
	}
	if f.acquired+f.reads+f.sends != 0 {
		t.Fatal("check endpoint must not read media or send")
	}
}

// The real route table enforces the policy before reading the upload: with
// a nil WhatsApp client any send attempt would answer "Not connected" (500).
func TestRealRoutesDenyBeforeMediaAccess(t *testing.T) {
	media := newTestMediaDirs(t)
	if err := os.WriteFile(filepath.Join(media.uploadDirAbs, "ok.jpg"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !media.tryAcquire() || !media.tryAcquire() {
		t.Fatal("slots not available")
	}
	token := newTestToken(t)
	mux := http.NewServeMux()
	registerRESTRoutes(mux, nil, nil, media, SendPolicy{}, nil)
	h := newRESTServer(Config{Token: token}, mux).Handler
	// Even with exhausted media slots the answer is 403, not 503: the policy runs first.
	rec := doSend(h, token, "/api/send", `{"recipient":"`+sendPhone+`","media_path":"ok.jpg"}`)
	if rec.Code != http.StatusForbidden || decodeSendResponse(t, rec).Status != "denied" {
		t.Fatalf("real routes: %d %s", rec.Code, rec.Body)
	}
}

func TestPolicyEndpointReportsSendPolicyVersion2(t *testing.T) {
	s := newTestStore(t, map[string]string{})
	send := mustSendPolicy(t, map[string]string{envSendMode: "allowlist", envSendAllowlist: sendPhone + "," + sendGroup})
	token := newTestToken(t)
	mux := http.NewServeMux()
	registerRESTRoutes(mux, nil, s, newTestMediaDirs(t), send, nil)
	h := newRESTServer(Config{Token: token}, mux).Handler
	req := httptest.NewRequest(http.MethodGet, "/api/policy", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if body["policy_version"] != float64(2) || body["send_mode"] != "allowlist" || body["send_allowlist_fingerprint"] != send.AllowlistFingerprint() {
		t.Fatalf("policy body: %v", body)
	}
	if body["send_allowlist_fingerprint"] == body["static_allowlist_fingerprint"] {
		t.Fatal("fingerprints must differ")
	}
	if strings.Contains(rec.Body.String(), sendPhone) || strings.Contains(rec.Body.String(), "120000000000000021") {
		t.Fatal("policy endpoint leaks recipients")
	}
}

func TestSendRefusalsAreLoggedWithoutFingerprints(t *testing.T) {
	logs := captureLogs(t, slog.LevelDebug, false)
	p := mustSendPolicy(t, map[string]string{envSendMode: "allowlist", envSendAllowlist: sendPhone})
	logSendPolicy(p)
	logSendPolicy(mustSendPolicy(t, map[string]string{envSendMode: "all"}))
	logSendPolicy(SendPolicy{})
	out := logs.String()
	if strings.Contains(out, sendPhone) || strings.Contains(out, "sha256:") {
		t.Fatalf("send policy log leaks data: %s", out)
	}
	for _, want := range []string{"mode=allowlist allowlist_entries=1", "event=send_policy_all", "mode=none"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
}
