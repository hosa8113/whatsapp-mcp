//go:build unix

package main

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// separateEnv describes the planned container layout below a temp dir:
// session/, messages/, media/uploads/, media/downloads/.
func separateEnv(base string) map[string]string {
	return map[string]string{
		envStoreDir:         filepath.Join(base, "session"),
		envMessagesDir:      filepath.Join(base, "messages"),
		envMediaUploadDir:   filepath.Join(base, "media", "uploads"),
		envMediaDownloadDir: filepath.Join(base, "media", "downloads"),
	}
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func TestLegacyLayoutUnchanged(t *testing.T) {
	rt := newTestRuntime(t, 1024)
	if rt.dirs.SeparateMessages() || rt.dirs.Messages != rt.dirs.Store || rt.prep.Messages != nil || rt.prep.messagesRoot() != rt.prep.Store {
		t.Fatalf("legacy layout changed: %+v", rt.dirs)
	}
	if got := strings.Join(dirNames(t, rt.dirs.Store), ","); got != "messages.db,whatsapp.db" {
		t.Fatalf("store contents %s", got)
	}
	cfg, err := loadConfig(envMap(map[string]string{envBridgeToken: newTestToken(t)}))
	if err != nil || cfg.Dirs.Messages != cfg.Dirs.Store || cfg.Dirs.SeparateMessages() {
		t.Fatalf("default config is not the legacy layout: %+v %v", cfg.Dirs, err)
	}
}

func TestSeparateMessagesDirectory(t *testing.T) {
	base := t.TempDir()
	dirs, err := loadRuntimeDirs(envMap(separateEnv(base)))
	if err != nil {
		t.Fatal(err)
	}
	prep, _, err := prepareRuntimeDirsAndFiles(dirs)
	if err != nil {
		t.Fatal(err)
	}
	defer prep.Close()
	if !dirs.SeparateMessages() || dirs.Messages != filepath.Join(base, "messages") || prep.Messages == nil {
		t.Fatalf("separate layout not applied: %+v", dirs)
	}
	for _, d := range []string{dirs.Store, dirs.Messages, dirs.MediaUpload, dirs.MediaDownload} {
		if p := perm(t, d); p != 0o700 {
			t.Fatalf("%s has %o", filepath.Base(d), p)
		}
	}
	if got := strings.Join(dirNames(t, dirs.Store), ","); got != sessionDBName {
		t.Fatalf("session directory contains %s", got)
	}
	if got := strings.Join(dirNames(t, dirs.Messages), ","); got != messagesDBName {
		t.Fatalf("messages directory contains %s", got)
	}
	for _, f := range []string{filepath.Join(dirs.Store, sessionDBName), filepath.Join(dirs.Messages, messagesDBName)} {
		if p := perm(t, f); p != 0o600 {
			t.Fatalf("%s has %o", filepath.Base(f), p)
		}
	}

	// The message store uses the messages directory, keeps the rollback
	// journal (no WAL) and creates its journal there, not next to the session.
	s, err := newMessageStoreAt(dirs.Messages, SyncPolicy{Mode: SyncModeAll})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var mode string
	if err := s.db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "delete" {
		t.Fatalf("journal_mode = %q (%v), want delete", mode, err)
	}
	if _, err := s.db.Exec("BEGIN; INSERT INTO chats(jid) VALUES ('10000000001@s.whatsapp.net');"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dirs.Messages, messagesDBName+"-journal")); err != nil {
		t.Fatalf("journal not in the messages directory: %v", err)
	}
	if got := strings.Join(dirNames(t, dirs.Store), ","); got != sessionDBName {
		t.Fatalf("message data reached the session directory: %s", got)
	}
	s.db.Exec("ROLLBACK")
}

func TestMessagesDirectoryMustBeSeparate(t *testing.T) {
	base := t.TempDir()
	store := filepath.Join(base, "session")
	up, down := filepath.Join(base, "up"), filepath.Join(base, "down")
	invalid := map[string]string{
		"equal to store":    store,
		"inside store":      filepath.Join(store, "messages"),
		"parent of store":   base,
		"inside upload":     filepath.Join(up, "messages"),
		"equal to download": down,
		"equal after clean": filepath.Join(store, "..", "session"),
		"query in path":     filepath.Join(base, "m?mode=memory"),
		"fragment in path":  filepath.Join(base, "m#x"),
		"control character": filepath.Join(base, "m\n"),
		"filesystem root":   "/",
	}
	for name, messages := range invalid {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{envStoreDir: store, envMessagesDir: messages, envMediaUploadDir: up, envMediaDownloadDir: down, envBridgeToken: newTestToken(t)}
			if _, err := loadConfig(envMap(env)); err == nil {
				t.Fatalf("messages directory %q accepted", messages)
			}
		})
	}
	// Store inside the messages directory: a read-only messages mount would expose the session
	env := map[string]string{envStoreDir: filepath.Join(base, "m", "session"), envMessagesDir: filepath.Join(base, "m"), envMediaUploadDir: up, envMediaDownloadDir: down}
	if _, err := loadRuntimeDirs(envMap(env)); err == nil || !strings.Contains(err.Error(), envMessagesDir) {
		t.Fatalf("store inside messages directory accepted: %v", err)
	}
}

func TestMessagesDirectorySymlinkAliasesRejected(t *testing.T) {
	// The messages directory itself is a symlink to the session directory.
	base := t.TempDir()
	env := separateEnv(base)
	os.MkdirAll(env[envStoreDir], 0o700)
	os.Symlink(env[envStoreDir], env[envMessagesDir])
	dirs, err := loadRuntimeDirs(envMap(env))
	if err != nil {
		t.Fatalf("string check should pass: %v", err)
	}
	if _, _, err := prepareRuntimeDirsAndFiles(dirs); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlinked messages directory accepted: %v", err)
	}

	// A symlinked parent makes the messages directory resolve to the session directory.
	base2 := t.TempDir()
	env2 := separateEnv(base2)
	os.MkdirAll(env2[envStoreDir], 0o700)
	os.Symlink(base2, filepath.Join(base2, "alias"))
	env2[envMessagesDir] = filepath.Join(base2, "alias", "session")
	dirs2, err := loadRuntimeDirs(envMap(env2))
	if err != nil {
		t.Fatalf("string check should pass: %v", err)
	}
	if _, _, err := prepareRuntimeDirsAndFiles(dirs2); err == nil || !strings.Contains(err.Error(), "overlap") {
		t.Fatalf("alias of the session directory accepted: %v", err)
	}

	// A symlinked parent places the session inside the messages directory.
	base3 := t.TempDir()
	env3 := separateEnv(base3)
	os.MkdirAll(env3[envMessagesDir], 0o700)
	os.Symlink(env3[envMessagesDir], filepath.Join(base3, "alias"))
	env3[envStoreDir] = filepath.Join(base3, "alias", "session")
	dirs3, err := loadRuntimeDirs(envMap(env3))
	if err != nil {
		t.Fatalf("string check should pass: %v", err)
	}
	if _, _, err := prepareRuntimeDirsAndFiles(dirs3); err == nil || !strings.Contains(err.Error(), "overlap") {
		t.Fatalf("session nested in messages directory via symlink accepted: %v", err)
	}
}

func fileHash(t *testing.T, path string) [32]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(data)
}

func TestNoAutomaticMigration(t *testing.T) {
	for _, name := range []string{messagesDBName, messagesDBName + "-journal", messagesDBName + "-wal"} {
		t.Run("legacy "+name+" in store", func(t *testing.T) {
			base := t.TempDir()
			env := separateEnv(base)
			os.MkdirAll(env[envStoreDir], 0o700)
			legacy := filepath.Join(env[envStoreDir], name)
			writeFile(t, legacy, []byte("synthetic legacy data"))
			before := fileHash(t, legacy)
			dirs, err := loadRuntimeDirs(envMap(env))
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = prepareRuntimeDirsAndFiles(dirs)
			if err == nil || !strings.Contains(err.Error(), "never moved") || strings.Contains(err.Error(), base) {
				t.Fatalf("legacy message database not reported: %v", err)
			}
			if fileHash(t, legacy) != before {
				t.Fatal("existing file was modified")
			}
			for _, d := range []string{env[envStoreDir], env[envMessagesDir]} {
				for _, created := range []string{sessionDBName, messagesDBName} {
					if p := filepath.Join(d, created); p != legacy {
						if _, err := os.Lstat(p); err == nil {
							t.Fatalf("%s was created despite the refusal", created)
						}
					}
				}
			}
		})
	}
	t.Run("session in messages directory", func(t *testing.T) {
		base := t.TempDir()
		env := separateEnv(base)
		os.MkdirAll(env[envMessagesDir], 0o700)
		misplaced := filepath.Join(env[envMessagesDir], sessionDBName)
		writeFile(t, misplaced, []byte("synthetic session"))
		before := fileHash(t, misplaced)
		dirs, _ := loadRuntimeDirs(envMap(env))
		if _, _, err := prepareRuntimeDirsAndFiles(dirs); err == nil || !strings.Contains(err.Error(), "never be stored in the messages directory") {
			t.Fatalf("session in messages directory accepted: %v", err)
		}
		if fileHash(t, misplaced) != before {
			t.Fatal("existing file was modified")
		}
	})
	t.Run("legacy layout keeps using the existing files", func(t *testing.T) {
		base := t.TempDir()
		store := filepath.Join(base, "store")
		os.MkdirAll(store, 0o700)
		for _, n := range []string{sessionDBName, messagesDBName} {
			writeFile(t, filepath.Join(store, n), nil)
		}
		dirs, _ := loadRuntimeDirs(envMap(map[string]string{envStoreDir: store, envMediaUploadDir: filepath.Join(base, "u"), envMediaDownloadDir: filepath.Join(base, "d")}))
		prep, _, err := prepareRuntimeDirsAndFiles(dirs)
		if err != nil {
			t.Fatal(err)
		}
		prep.Close()
	})
}
