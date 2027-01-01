//go:build linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The real bridge, only through the isolated harness (own network namespace,
// only lo): the schema guard runs before any database write, before the
// generation is raised and before REST or WhatsApp.

func bridgeDirs(t *testing.T) (base, store, messages string) {
	t.Helper()
	base = t.TempDir()
	store, messages = filepath.Join(base, "store"), filepath.Join(base, "messages")
	for _, d := range []string{store, messages} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return base, store, messages
}

func withoutLock(m map[string]string, store string) map[string]string {
	delete(m, filepath.Join(store, sessionLockName))
	return m
}

func TestBridgeRefusesSchemasBeforeAnyWrite(t *testing.T) {
	cases := map[string]struct {
		setup    func(t *testing.T, store, messages string)
		session  string
		messages string
	}{
		"older whatsmeow schema": {func(t *testing.T, store, messages string) {
			execSQL(t, makeSessionDB(t, store, 1), "UPDATE whatsmeow_version SET version=15")
			makeMessagesDB(t, messages)
		}, dbOlder, dbAbsent},
		"newer whatsmeow schema": {func(t *testing.T, store, messages string) {
			execSQL(t, makeSessionDB(t, store, 1), "UPDATE whatsmeow_version SET version=17")
			makeMessagesDB(t, messages)
		}, dbNewer, dbAbsent},
		"unknown messages schema": {func(t *testing.T, store, messages string) {
			makeSessionDB(t, store, 1)
			execSQL(t, makeMessagesDB(t, messages), "ALTER TABLE chats ADD COLUMN synthetic TEXT")
		}, dbSupported, dbUnknown},
		"corrupt session": {func(t *testing.T, store, messages string) {
			writeFile(t, filepath.Join(store, sessionDBName), []byte("SYNTHETIC-SESSION"))
		}, dbCorrupt, dbAbsent},
		"hot journal": {func(t *testing.T, store, messages string) {
			makeSessionDB(t, store, 1)
			makeMessagesDB(t, messages)
			writeFile(t, filepath.Join(store, sessionDBName+"-journal"), []byte("SYNTHETIC-JOURNAL"))
		}, dbIncomplete, dbAbsent},
		"registered session without database": {func(t *testing.T, store, messages string) {
			writeFile(t, filepath.Join(store, sessionMarkerName), []byte("whatsapp-mcp-session-instance 1 "+strings.Repeat("b", 32)+"\n"))
		}, dbMissingSess, dbAbsent},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			base, store, messages := bridgeDirs(t)
			tc.setup(t, store, messages)
			before := dirState(t, store, messages)
			res := runIsolatedBridge(t, base, nil)
			if res.code != 1 || indexOf(res.events, "session_schema_refused") < 0 {
				t.Fatalf("expected session_schema_refused, got %d %v", res.code, res.events)
			}
			for _, forbidden := range []string{"session_schema_checked", "session_generation_advanced", "device_created",
				"whatsapp_session_start", "rest_listening", "runtime_permissions_tightened"} {
				if indexOf(res.events, forbidden) >= 0 {
					t.Fatalf("refused bridge continued: %s in %v", forbidden, res.events)
				}
			}
			for _, l := range res.lines {
				if l["msg"] == "session_schema_refused" && (l["session"] != tc.session || l["messages"] != tc.messages) {
					t.Fatalf("refusal logged %v/%v, want %s/%s", l["session"], l["messages"], tc.session, tc.messages)
				}
			}
			if after := withoutLock(dirState(t, store, messages), store); !reflect.DeepEqual(before, after) {
				t.Fatalf("the refused bridge changed files:\nbefore %v\nafter  %v", before, after)
			}
		})
	}
}

func TestBridgeRaisesTheGenerationAfterTheGuard(t *testing.T) {
	base, store, _ := bridgeDirs(t)
	genPath := filepath.Join(store, sessionGenerationName)
	for run, want := range []string{"1", "2"} {
		res := runIsolatedBridge(t, base, nil)
		lock, checked := indexOf(res.events, "session_lock_acquired"), indexOf(res.events, "session_schema_checked")
		raised, start := indexOf(res.events, "session_generation_advanced"), indexOf(res.events, "whatsapp_session_start")
		if res.code != 1 || indexOf(res.events, "pairing_requires_terminal") < 0 ||
			!(lock >= 0 && lock < checked && checked < raised && raised < start) {
			t.Fatalf("run %d: exit %d, events %v", run, res.code, res.events)
		}
		for _, l := range res.lines {
			if l["msg"] == "session_schema_checked" {
				wantSession := map[int]string{0: dbAbsent, 1: dbSupported}[run]
				if l["session"] != wantSession || l["fresh"] != (run == 0) {
					t.Fatalf("run %d: checked %v", run, l)
				}
			}
		}
		data, _ := os.ReadFile(genPath)
		if string(data) != sessionGenerationPrefix+want+"\n" {
			t.Fatalf("run %d: generation %q", run, data)
		}
	}
}

func TestBridgeStopsOnAnUnsafeGeneration(t *testing.T) {
	base, store, _ := bridgeDirs(t)
	writeFile(t, filepath.Join(store, sessionGenerationName), []byte("not a counter\n"))
	res := runIsolatedBridge(t, base, nil)
	if res.code != 1 || indexOf(res.events, "session_generation_failed") < 0 {
		t.Fatalf("expected session_generation_failed, got %d %v", res.code, res.events)
	}
	for _, forbidden := range []string{"device_created", "whatsapp_session_start", "rest_listening"} {
		if indexOf(res.events, forbidden) >= 0 {
			t.Fatalf("bridge continued: %s", forbidden)
		}
	}
	for _, db := range []string{filepath.Join(store, sessionDBName), filepath.Join(base, "messages", messagesDBName)} {
		if _, err := os.Lstat(db); err == nil {
			t.Fatalf("%s was created although the generation could not be raised", filepath.Base(db))
		}
	}
}

func TestHealthcheckNeverTouchesTheGeneration(t *testing.T) {
	base, store, _ := bridgeDirs(t)
	writeFile(t, filepath.Join(store, sessionGenerationName), []byte(sessionGenerationPrefix+"4\n"))
	before := dirState(t, store)
	env := map[string]string{
		"WHATSAPP_BRIDGE_TOKEN": syntheticToken(t), "WHATSAPP_BRIDGE_PORT": freePort(t),
		"WHATSAPP_STORE_DIR": store, "WHATSAPP_MEDIA_DOWNLOAD_DIR": filepath.Join(base, "dl"),
		"WHATSAPP_MEDIA_UPLOAD_DIR": filepath.Join(base, "ul"),
	}
	var out bytes.Buffer
	runHealthcheck(nil, func(k string) string { return env[k] }, &out)
	if after := dirState(t, store); !reflect.DeepEqual(before, after) {
		t.Fatal("the healthcheck changed the store directory")
	}
}
