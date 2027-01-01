//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.mau.fi/whatsmeow/store/sqlstore"
)

// Synthetic databases only: the session schema is created by the pinned
// whatsmeow itself, messages.db by the bridge's own newMessageStoreAt.

type guardEnv struct {
	base, store, messages string
	prep                  *preparedDirs
}

func newGuardEnv(t *testing.T, separate bool) *guardEnv {
	t.Helper()
	base := t.TempDir()
	env := map[string]string{
		envStoreDir:         filepath.Join(base, "store"),
		envMediaDownloadDir: filepath.Join(base, "dl"),
		envMediaUploadDir:   filepath.Join(base, "ul"),
	}
	if separate {
		env[envMessagesDir] = filepath.Join(base, "messages")
	}
	dirs, err := loadRuntimeDirs(envMap(env))
	if err != nil {
		t.Fatal(err)
	}
	prep, _, err := prepareRuntimeDirs(dirs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(prep.Close)
	return &guardEnv{base: base, store: dirs.Store, messages: dirs.Messages, prep: prep}
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// makeSessionDB: the current whatsmeow schema with `devices` synthetic devices.
func makeSessionDB(t *testing.T, dir string, devices int) string {
	t.Helper()
	path := filepath.Join(dir, sessionDBName)
	c, err := sqlstore.New(context.Background(), "sqlite3", "file:"+path+"?_foreign_keys=on", nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	for i := 0; i < devices; i++ {
		execSQL(t, path, `INSERT INTO whatsmeow_device (jid, lid, registration_id, noise_key, identity_key, signed_pre_key,
			signed_pre_key_id, signed_pre_key_sig, adv_key, adv_details, adv_account_sig, adv_account_sig_key, adv_device_sig)
			VALUES (?, ?, 1, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)`,
			fmt.Sprintf("1000000000%d:1@s.whatsapp.net", i+1), fmt.Sprintf("10000000000000%d:1@lid", i+1),
			randomBytes(t, 32), randomBytes(t, 32), randomBytes(t, 32), randomBytes(t, 64), randomBytes(t, 32),
			randomBytes(t, 16), randomBytes(t, 64), randomBytes(t, 32), randomBytes(t, 64))
	}
	os.Chmod(path, 0o600)
	return path
}

func makeMessagesDB(t *testing.T, dir string) string {
	t.Helper()
	store, err := newMessageStoreAt(dir, SyncPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	path := filepath.Join(dir, messagesDBName)
	execSQL(t, path, "INSERT INTO chats VALUES ('120000000000000001@g.us', 'synthetic', NULL)")
	os.Chmod(path, 0o600)
	return path
}

func execSQL(t *testing.T, path, query string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

// dirState: names, sizes, modes, times and content hashes of every entry.
func dirState(t *testing.T, dirs ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			p := filepath.Join(d, e.Name())
			fi, err := os.Lstat(p)
			if err != nil {
				t.Fatal(err)
			}
			h := ""
			if fi.Mode().IsRegular() {
				data, _ := os.ReadFile(p)
				sum := sha256.Sum256(data)
				h = hex.EncodeToString(sum[:])
			}
			out[p] = fmt.Sprintf("%v %d %d %s", fi.Mode(), fi.Size(), fi.ModTime().UnixNano(), h)
		}
	}
	return out
}

func runGuard(t *testing.T, g *guardEnv) (*schemaCheck, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), schemaCheckTimeout)
	defer cancel()
	before := dirState(t, g.store, g.messages)
	c, err := checkDatabaseSchemas(ctx, g.prep)
	if after := dirState(t, g.store, g.messages); !reflect.DeepEqual(before, after) {
		t.Fatalf("the schema guard changed files:\nbefore %v\nafter  %v", before, after)
	}
	return c, err
}

func wantRefusal(t *testing.T, err error, session, messages string) {
	t.Helper()
	var r *schemaRefusal
	if !errors.As(err, &r) || !errors.Is(err, errSchemaRefused) {
		t.Fatalf("expected a schema refusal, got %v", err)
	}
	if r.session != session || r.messages != messages {
		t.Fatalf("refusal states %s/%s, want %s/%s (%s)", r.session, r.messages, session, messages, r.reason)
	}
}

func TestSchemaGuardFreshInstallation(t *testing.T) {
	for _, separate := range []bool{false, true} {
		for _, empty := range []bool{false, true} {
			g := newGuardEnv(t, separate)
			if empty { // files an earlier start pre-created
				writeFile(t, filepath.Join(g.store, sessionDBName), nil)
				writeFile(t, filepath.Join(g.messages, messagesDBName), nil)
			}
			c, err := runGuard(t, g)
			if err != nil || !c.Fresh || c.Session != dbAbsent || c.Messages != dbAbsent || c.Registered {
				t.Fatalf("separate=%v empty=%v: %+v %v", separate, empty, c, err)
			}
		}
	}
}

func TestSchemaGuardSupported(t *testing.T) {
	for _, separate := range []bool{false, true} {
		g := newGuardEnv(t, separate)
		makeSessionDB(t, g.store, 1)
		makeMessagesDB(t, g.messages)
		writeFile(t, filepath.Join(g.store, sessionMarkerName), []byte("whatsapp-mcp-session-instance 1 "+strings.Repeat("0", 32)+"\n"))
		c, err := runGuard(t, g)
		if err != nil || c.Fresh || c.Session != dbSupported || c.Messages != dbSupported || !c.Registered {
			t.Fatalf("separate=%v: %+v %v", separate, c, err)
		}
		if _, err := os.Lstat(filepath.Join(g.store, sessionDBName+"-journal")); err == nil {
			t.Fatal("the read-only check created a journal")
		}
	}
}

func TestSchemaGuardUnfinishedPairing(t *testing.T) {
	g := newGuardEnv(t, true)
	makeSessionDB(t, g.store, 0)
	c, err := runGuard(t, g)
	if err != nil || c.Session != dbSupported || c.Messages != dbAbsent {
		t.Fatalf("unpaired session without messages.db: %+v %v", c, err)
	}
	// the same with a registered session: messages.db must exist
	writeFile(t, filepath.Join(g.store, sessionMarkerName), []byte("x"))
	_, err = runGuard(t, g)
	wantRefusal(t, err, dbSupported, dbIncomplete)
}

func TestSchemaGuardRefusesOlderNewerAndUnknownSessions(t *testing.T) {
	cases := []struct {
		name, want string
		change     []string
	}{
		{"older", dbOlder, []string{"UPDATE whatsmeow_version SET version=15"}},
		{"much older", dbOlder, []string{"UPDATE whatsmeow_version SET version=3, compat=3"}},
		{"newer", dbNewer, []string{"UPDATE whatsmeow_version SET version=17"}},
		{"newer compatible", dbNewer, []string{"UPDATE whatsmeow_version SET version=17, compat=8"}},
		{"other compat", dbUnknown, []string{"UPDATE whatsmeow_version SET compat=9"}},
		{"two version rows", dbUnknown, []string{"INSERT INTO whatsmeow_version VALUES (16, 8)"}},
		{"no version row", dbUnknown, []string{"DELETE FROM whatsmeow_version"}},
		{"null version", dbUnknown, []string{"UPDATE whatsmeow_version SET version=NULL"}},
		{"no version table", dbUnknown, []string{"DROP TABLE whatsmeow_version"}},
		{"extra column", dbUnknown, []string{"ALTER TABLE whatsmeow_contacts ADD COLUMN synthetic TEXT"}},
		{"extra table", dbUnknown, []string{"CREATE TABLE synthetic (x)"}},
		{"odd table name", dbUnknown, []string{`CREATE TABLE "Synthetic-1" (x)`}},
		{"missing table", dbUnknown, []string{"DROP TABLE whatsmeow_nct_salt"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := newGuardEnv(t, true)
			path := makeSessionDB(t, g.store, 1)
			makeMessagesDB(t, g.messages)
			for _, q := range tc.change {
				execSQL(t, path, q)
			}
			_, err := runGuard(t, g)
			wantRefusal(t, err, tc.want, dbAbsent)
		})
	}
	t.Run("two devices", func(t *testing.T) {
		g := newGuardEnv(t, true)
		makeSessionDB(t, g.store, 2)
		makeMessagesDB(t, g.messages)
		_, err := runGuard(t, g)
		wantRefusal(t, err, dbUnknown, dbAbsent)
	})
}

func TestSchemaGuardRefusesCorruptDatabases(t *testing.T) {
	t.Run("not sqlite", func(t *testing.T) {
		g := newGuardEnv(t, true)
		writeFile(t, filepath.Join(g.store, sessionDBName), []byte("SYNTHETIC-SESSION"))
		_, err := runGuard(t, g)
		wantRefusal(t, err, dbCorrupt, dbAbsent)
	})
	t.Run("wal mode", func(t *testing.T) {
		g := newGuardEnv(t, true)
		path := makeSessionDB(t, g.store, 1)
		makeMessagesDB(t, g.messages)
		execSQL(t, path, "PRAGMA journal_mode=WAL")
		for _, s := range []string{"-wal", "-shm"} {
			os.Remove(path + s)
		}
		_, err := runGuard(t, g)
		wantRefusal(t, err, dbCorrupt, dbAbsent)
	})
	t.Run("damaged page", func(t *testing.T) {
		g := newGuardEnv(t, true)
		path := makeSessionDB(t, g.store, 1)
		makeMessagesDB(t, g.messages)
		db, _ := sql.Open("sqlite3", "file:"+path)
		var root, pageSize int
		db.QueryRow("SELECT rootpage FROM sqlite_master WHERE name='whatsmeow_device'").Scan(&root)
		db.QueryRow("PRAGMA page_size").Scan(&pageSize)
		db.Close()
		data, _ := os.ReadFile(path)
		if root < 2 || (root)*pageSize > len(data) {
			t.Fatalf("unexpected layout %d/%d", root, pageSize)
		}
		for i := (root - 1) * pageSize; i < (root-1)*pageSize+8; i++ {
			data[i] ^= 0xa5 // the b-tree page header of a table with a row
		}
		writeFile(t, path, data)
		_, err := runGuard(t, g)
		wantRefusal(t, err, dbCorrupt, dbAbsent)
	})
	t.Run("corrupt messages", func(t *testing.T) {
		g := newGuardEnv(t, true)
		makeSessionDB(t, g.store, 1)
		writeFile(t, filepath.Join(g.messages, messagesDBName), []byte("SYNTHETIC-MESSAGES"))
		_, err := runGuard(t, g)
		wantRefusal(t, err, dbSupported, dbCorrupt)
	})
}

func TestSchemaGuardRefusesUnknownMessagesSchemas(t *testing.T) {
	for name, q := range map[string]string{
		"extra table":  "CREATE TABLE synthetic (x)",
		"extra column": "ALTER TABLE chats ADD COLUMN synthetic TEXT",
		"index":        "CREATE INDEX synthetic ON messages(timestamp)",
		"user version": "PRAGMA user_version=1",
	} {
		t.Run(name, func(t *testing.T) {
			g := newGuardEnv(t, true)
			makeSessionDB(t, g.store, 1)
			execSQL(t, makeMessagesDB(t, g.messages), q)
			_, err := runGuard(t, g)
			wantRefusal(t, err, dbSupported, dbUnknown)
		})
	}
	t.Run("older bridge schema", func(t *testing.T) {
		g := newGuardEnv(t, true)
		makeSessionDB(t, g.store, 1)
		path := filepath.Join(g.messages, messagesDBName)
		execSQL(t, path, "CREATE TABLE chats (jid TEXT PRIMARY KEY, name TEXT, last_message_time TIMESTAMP)")
		os.Chmod(path, 0o600)
		_, err := runGuard(t, g)
		wantRefusal(t, err, dbSupported, dbUnknown)
	})
}

func TestSchemaGuardRefusesIncompleteStates(t *testing.T) {
	t.Run("hot journal", func(t *testing.T) {
		g := newGuardEnv(t, true)
		makeSessionDB(t, g.store, 1)
		makeMessagesDB(t, g.messages)
		writeFile(t, filepath.Join(g.store, sessionDBName+"-journal"), []byte("SYNTHETIC-JOURNAL"))
		_, err := runGuard(t, g)
		wantRefusal(t, err, dbIncomplete, dbAbsent)
	})
	for _, s := range []string{"-wal", "-shm"} {
		t.Run("messages"+s, func(t *testing.T) {
			g := newGuardEnv(t, true)
			makeSessionDB(t, g.store, 1)
			makeMessagesDB(t, g.messages)
			writeFile(t, filepath.Join(g.messages, messagesDBName+s), nil)
			_, err := runGuard(t, g)
			wantRefusal(t, err, dbAbsent, dbIncomplete)
		})
	}
	t.Run("empty journal is not hot", func(t *testing.T) {
		g := newGuardEnv(t, true)
		makeSessionDB(t, g.store, 1)
		makeMessagesDB(t, g.messages)
		writeFile(t, filepath.Join(g.store, sessionDBName+"-journal"), nil)
		if c, err := runGuard(t, g); err != nil || c.Session != dbSupported {
			t.Fatalf("%+v %v", c, err)
		}
	})
	t.Run("messages without session", func(t *testing.T) {
		g := newGuardEnv(t, true)
		makeMessagesDB(t, g.messages)
		_, err := runGuard(t, g)
		wantRefusal(t, err, dbAbsent, dbIncomplete)
	})
	t.Run("paired session without messages", func(t *testing.T) {
		g := newGuardEnv(t, true)
		makeSessionDB(t, g.store, 1)
		_, err := runGuard(t, g)
		wantRefusal(t, err, dbSupported, dbIncomplete)
	})
}

func TestSchemaGuardNeverReinitialisesARegisteredSession(t *testing.T) {
	for _, state := range []string{"missing", "empty"} {
		t.Run(state, func(t *testing.T) {
			g := newGuardEnv(t, true)
			writeFile(t, filepath.Join(g.store, sessionMarkerName), []byte("whatsapp-mcp-session-instance 1 "+strings.Repeat("a", 32)+"\n"))
			if state == "empty" {
				writeFile(t, filepath.Join(g.store, sessionDBName), nil)
			}
			c, err := runGuard(t, g)
			wantRefusal(t, err, dbMissingSess, dbAbsent)
			if c.Fresh {
				t.Fatal("a registered session was treated as a fresh installation")
			}
		})
	}
	t.Run("marker is not a file", func(t *testing.T) {
		g := newGuardEnv(t, true)
		os.Symlink("elsewhere", filepath.Join(g.store, sessionMarkerName))
		if _, err := runGuard(t, g); err == nil || errors.Is(err, errSchemaRefused) {
			t.Fatalf("symlinked marker: %v", err)
		}
	})
}

func TestSchemaGuardRefusesUnsafeFiles(t *testing.T) {
	t.Run("symlink", func(t *testing.T) {
		g := newGuardEnv(t, true)
		real := makeSessionDB(t, t.TempDir(), 1)
		os.Symlink(real, filepath.Join(g.store, sessionDBName))
		if _, err := runGuard(t, g); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("symlink: %v", err)
		}
	})
	t.Run("hard link", func(t *testing.T) {
		g := newGuardEnv(t, true)
		path := makeSessionDB(t, g.store, 1)
		makeMessagesDB(t, g.messages)
		os.Link(path, filepath.Join(g.base, "copy"))
		if _, err := runGuard(t, g); err == nil || !strings.Contains(err.Error(), "hard links") {
			t.Fatalf("hard link: %v", err)
		}
	})
	t.Run("fifo sidecar", func(t *testing.T) {
		g := newGuardEnv(t, true)
		makeSessionDB(t, g.store, 1)
		if err := mkfifo(filepath.Join(g.store, sessionDBName+"-wal")); err != nil {
			t.Skip("no fifo support")
		}
		if _, err := runGuard(t, g); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("fifo: %v", err)
		}
	})
}

func TestSchemaRecheckDetectsReplacedFiles(t *testing.T) {
	g := newGuardEnv(t, true)
	path := makeSessionDB(t, g.store, 1)
	makeMessagesDB(t, g.messages)
	c, err := runGuard(t, g)
	if err != nil {
		t.Fatal(err)
	}
	if err := recheckDatabaseFiles(g.prep, c); err != nil {
		t.Fatalf("unchanged files refused: %v", err)
	}
	data, _ := os.ReadFile(path)
	os.Remove(path)
	writeFile(t, path, data) // same bytes, new inode
	if err := recheckDatabaseFiles(g.prep, c); err == nil || !strings.Contains(err.Error(), "changed after") {
		t.Fatalf("replaced session database accepted: %v", err)
	}

	f := newGuardEnv(t, true)
	c, err = runGuard(t, f)
	if err != nil || !c.Fresh {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(f.store, sessionDBName), nil)
	writeFile(t, filepath.Join(f.messages, messagesDBName), nil)
	if err := recheckDatabaseFiles(f.prep, c); err != nil {
		t.Fatalf("pre-created empty files refused: %v", err)
	}
	makeSessionDB(t, t.TempDir(), 0)
	writeFile(t, filepath.Join(f.store, sessionDBName), []byte("SYNTHETIC"))
	if err := recheckDatabaseFiles(f.prep, c); err == nil || !strings.Contains(err.Error(), "appeared") {
		t.Fatalf("file with content accepted for a fresh installation: %v", err)
	}
}

// --- binding to the shared compatibility definition -------------------------

type schemaCompat struct {
	Format      string `json:"format"`
	RuleVersion int    `json:"rule_version"`
	Session     struct {
		Engine  string              `json:"engine"`
		Version int                 `json:"version"`
		Compat  int                 `json:"compat"`
		Tables  map[string][]string `json:"tables"`
	} `json:"session"`
	Messages struct {
		Fingerprint string `json:"fingerprint_sha256"`
		UserVersion int    `json:"user_version"`
	} `json:"messages"`
	Label string `json:"label"`
}

// pythonJSON encodes sqlite_master rows like json.dumps(rows, separators=(",", ":"))
// in the deployment (ASCII schema text only).
func pythonJSON(t *testing.T, rows [][4]sql.NullString) string {
	t.Helper()
	var b strings.Builder
	b.WriteByte('[')
	for i, r := range rows {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('[')
		for j, v := range r {
			if j > 0 {
				b.WriteByte(',')
			}
			if !v.Valid {
				b.WriteString("null")
				continue
			}
			b.WriteByte('"')
			for _, c := range []byte(v.String) {
				switch {
				case c == '"' || c == '\\':
					b.WriteByte('\\')
					b.WriteByte(c)
				case c == '\n':
					b.WriteString(`\n`)
				case c == '\t':
					b.WriteString(`\t`)
				case c == '\r':
					b.WriteString(`\r`)
				case c < 0x20 || c >= 0x7f:
					t.Fatalf("schema text with byte %#x is not covered", c)
				default:
					b.WriteByte(c)
				}
			}
			b.WriteByte('"')
		}
		b.WriteByte(']')
	}
	b.WriteByte(']')
	return b.String()
}

func TestExpectedSchemasMatchTheSharedDefinition(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "testdata", "schema_compat.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want schemaCompat
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	exp, err := expectedSchemas(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want.Format != "whatsapp-mcp-schema-compat" || want.RuleVersion != 1 || want.Session.Engine != "whatsmeow" {
		t.Fatalf("unexpected definition header %+v", want)
	}
	if exp.version != want.Session.Version || exp.compat != want.Session.Compat {
		t.Fatalf("whatsmeow writes %d/%d, the definition says %d/%d", exp.version, exp.compat, want.Session.Version, want.Session.Compat)
	}
	if !sameTables(exp.tables, want.Session.Tables) {
		t.Fatalf("whatsmeow tables differ from the definition:\n%v\n%v", exp.tables, want.Session.Tables)
	}
	sum := sha256.Sum256([]byte(pythonJSON(t, exp.messages)))
	if got := hex.EncodeToString(sum[:]); got != want.Messages.Fingerprint || want.Messages.UserVersion != 0 {
		t.Fatalf("messages.db fingerprint %s, the definition says %s", got, want.Messages.Fingerprint)
	}
	label := fmt.Sprintf("1:whatsmeow-%d-%d:messages-%s", exp.version, exp.compat, want.Messages.Fingerprint)
	if want.Label != label {
		t.Fatalf("label %s, want %s", want.Label, label)
	}
}
