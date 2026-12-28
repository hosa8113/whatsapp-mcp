//go:build unix

package main

import (
	"bytes"
	"database/sql"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type testRuntime struct {
	base   string
	dirs   RuntimeDirs
	prep   *preparedDirs
	media  *MediaDirs
	limits Limits
}

// newTestRuntime prepares synthetic runtime directories below t.TempDir().
func newTestRuntime(t *testing.T, maxMedia int64) *testRuntime {
	t.Helper()
	base := t.TempDir()
	env := map[string]string{
		envStoreDir:         filepath.Join(base, "store"),
		envMediaDownloadDir: filepath.Join(base, "media", "downloads"),
		envMediaUploadDir:   filepath.Join(base, "media", "uploads"),
	}
	dirs, err := loadRuntimeDirs(envMap(env))
	if err != nil {
		t.Fatal(err)
	}
	prep, _, err := prepareRuntimeDirsAndFiles(dirs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(prep.Close)
	limits := Limits{MaxRequestBytes: defaultMaxRequestBytes, MaxUploadBytes: maxMedia, MaxDownloadBytes: maxMedia}
	return &testRuntime{base: base, dirs: dirs, prep: prep, media: newMediaDirs(dirs, prep, limits), limits: limits}
}

func perm(t *testing.T, path string) fs.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// --- permissions --------------------------------------------------------------

func TestRuntimeDirectoriesAndDatabasesArePrivate(t *testing.T) {
	rt := newTestRuntime(t, 1024)
	for _, d := range []string{rt.dirs.Store, rt.dirs.MediaDownload, rt.dirs.MediaUpload} {
		if p := perm(t, d); p != 0o700 {
			t.Fatalf("%s has %o, want 700", filepath.Base(d), p)
		}
	}
	for _, f := range []string{sessionDBName, messagesDBName} {
		if p := perm(t, filepath.Join(rt.dirs.Store, f)); p != 0o600 {
			t.Fatalf("%s has %o, want 600", f, p)
		}
	}
}

func TestExistingInsecurePermissionsAreDetectedAndTightened(t *testing.T) {
	base := t.TempDir()
	store := filepath.Join(base, "store")
	if err := os.MkdirAll(store, 0o755); err != nil {
		t.Fatal(err)
	}
	os.Chmod(store, 0o755)
	for _, name := range []string{sessionDBName, messagesDBName + "-wal"} {
		writeFile(t, filepath.Join(store, name), []byte("synthetic"))
		os.Chmod(filepath.Join(store, name), 0o644)
	}
	unrelated := filepath.Join(store, "unrelated.txt")
	writeFile(t, unrelated, []byte("x"))
	os.Chmod(unrelated, 0o644)

	dirs, err := loadRuntimeDirs(envMap(map[string]string{
		envStoreDir: store, envMediaDownloadDir: filepath.Join(base, "dl"), envMediaUploadDir: filepath.Join(base, "up"),
	}))
	if err != nil {
		t.Fatal(err)
	}
	prep, warnings, err := prepareRuntimeDirsAndFiles(dirs)
	if err != nil {
		t.Fatal(err)
	}
	prep.Close()
	if len(warnings) != 3 {
		t.Fatalf("want 3 warnings (dir, db, wal), got %v", warnings)
	}
	if perm(t, store) != 0o700 || perm(t, filepath.Join(store, sessionDBName)) != 0o600 || perm(t, filepath.Join(store, messagesDBName+"-wal")) != 0o600 {
		t.Fatal("insecure permissions were not tightened")
	}
	if perm(t, unrelated) != 0o644 {
		t.Fatal("permissions of unrelated files must not be changed")
	}
	for _, w := range warnings {
		if strings.Contains(w, base) {
			t.Fatal("warning contains a path")
		}
	}
}

func TestSQLiteWALAndSHMArePrivate(t *testing.T) {
	rt := newTestRuntime(t, 1024)
	for _, name := range []string{messagesDBName, sessionDBName} {
		db, err := sql.Open("sqlite3", "file:"+filepath.Join(rt.dirs.Store, name)+"?_journal_mode=WAL")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("CREATE TABLE IF NOT EXISTS t(x); INSERT INTO t VALUES (1)"); err != nil {
			t.Fatal(err)
		}
		for _, suffix := range []string{"-wal", "-shm"} {
			if p := perm(t, filepath.Join(rt.dirs.Store, name+suffix)); p != 0o600 {
				t.Fatalf("%s%s has %o, want 600", name, suffix, p)
			}
		}
		db.Close()
	}
}

func TestPrivateUmask(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	setPrivateUmask()
	path := filepath.Join(t.TempDir(), "created")
	if err := os.WriteFile(path, []byte("x"), 0o666); err != nil {
		t.Fatal(err)
	}
	if p := perm(t, path); p != 0o600 {
		t.Fatalf("file created under private umask has %o", p)
	}
}

func TestSymlinkAsDatabaseRejected(t *testing.T) {
	base := t.TempDir()
	store := filepath.Join(base, "store")
	os.MkdirAll(store, 0o700)
	target := filepath.Join(base, "elsewhere.db")
	writeFile(t, target, nil)
	if err := os.Symlink(target, filepath.Join(store, sessionDBName)); err != nil {
		t.Fatal(err)
	}
	dirs, _ := loadRuntimeDirs(envMap(map[string]string{
		envStoreDir: store, envMediaDownloadDir: filepath.Join(base, "dl"), envMediaUploadDir: filepath.Join(base, "up"),
	}))
	if _, _, err := prepareRuntimeDirsAndFiles(dirs); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlinked session database accepted: %v", err)
	}
}

func TestSymlinkedOrHardlinkedRuntimeEntriesRejected(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	os.MkdirAll(real, 0o700)
	os.Symlink(real, filepath.Join(base, "store"))
	dirs, _ := loadRuntimeDirs(envMap(map[string]string{
		envStoreDir: filepath.Join(base, "store"), envMediaDownloadDir: filepath.Join(base, "dl"), envMediaUploadDir: filepath.Join(base, "up"),
	}))
	if _, _, err := prepareRuntimeDirsAndFiles(dirs); err == nil {
		t.Fatal("symlinked store directory accepted")
	}

	base2 := t.TempDir()
	store := filepath.Join(base2, "store")
	os.MkdirAll(store, 0o700)
	writeFile(t, filepath.Join(store, messagesDBName), nil)
	os.Link(filepath.Join(store, messagesDBName), filepath.Join(base2, "copy.db"))
	dirs2, _ := loadRuntimeDirs(envMap(map[string]string{
		envStoreDir: store, envMediaDownloadDir: filepath.Join(base2, "dl"), envMediaUploadDir: filepath.Join(base2, "up"),
	}))
	if _, _, err := prepareRuntimeDirsAndFiles(dirs2); err == nil || !strings.Contains(err.Error(), "hard link") {
		t.Fatalf("hard-linked database accepted: %v", err)
	}
}

func TestOverlapViaSymlinkedParentRejected(t *testing.T) {
	base := t.TempDir()
	store := filepath.Join(base, "store")
	os.MkdirAll(store, 0o700)
	os.Symlink(store, filepath.Join(base, "alias"))
	dirs, err := loadRuntimeDirs(envMap(map[string]string{
		envStoreDir: store, envMediaDownloadDir: filepath.Join(base, "dl"), envMediaUploadDir: filepath.Join(base, "alias", "uploads"),
	}))
	if err != nil {
		t.Fatalf("string check should pass, real-path check must catch it: %v", err)
	}
	if _, _, err := prepareRuntimeDirsAndFiles(dirs); err == nil || !strings.Contains(err.Error(), "overlap") {
		t.Fatalf("overlap through symlinked parent accepted: %v", err)
	}
}

// --- upload path security -----------------------------------------------------

func TestUploadValidFile(t *testing.T) {
	rt := newTestRuntime(t, 1024)
	writeFile(t, filepath.Join(rt.dirs.MediaUpload, "photo.jpg"), []byte("synthetic image"))
	for _, req := range []string{"photo.jpg", filepath.Join(rt.dirs.MediaUpload, "photo.jpg")} {
		m, err := rt.media.ReadUpload(req)
		if err != nil || m.Name != "photo.jpg" || string(m.Data) != "synthetic image" {
			t.Fatalf("valid upload %q rejected: %v", req, err)
		}
	}
}

func TestUploadRejectsPathsOutsideUploadDir(t *testing.T) {
	rt := newTestRuntime(t, 1024)
	secret := filepath.Join(rt.base, "outside.txt")
	writeFile(t, secret, []byte("synthetic secret"))
	writeFile(t, filepath.Join(rt.dirs.Store, "notes.txt"), []byte("synthetic"))
	cases := []string{
		secret,
		"/etc/passwd",
		filepath.Join(rt.dirs.Store, sessionDBName),
		filepath.Join(rt.dirs.Store, "notes.txt"),
		"../../store/" + sessionDBName,
		"../outside.txt",
		filepath.Join(rt.dirs.MediaUpload, "..", "..", "outside.txt"),
		filepath.Join(rt.dirs.MediaUpload, "sub", "x.jpg"),
		rt.dirs.MediaUpload,
	}
	for _, req := range cases {
		if _, err := rt.media.ReadUpload(req); !errors.Is(err, errMediaNotAllowed) {
			t.Errorf("%q: got %v, want errMediaNotAllowed", req, err)
		}
	}
}

func TestUploadRejectsInvalidNames(t *testing.T) {
	rt := newTestRuntime(t, 1024)
	for _, name := range []string{"", ".", "..", "a/b", `a\b`, "x\x00y", "x\ny", "x\ty", strings.Repeat("a", 256), "\xff\xfe"} {
		if _, err := rt.media.ReadUpload(name); !errors.Is(err, errMediaNotAllowed) {
			t.Errorf("%q: got %v", name, err)
		}
	}
}

func TestUploadRejectsSymlinks(t *testing.T) {
	rt := newTestRuntime(t, 1024)
	outside := filepath.Join(rt.base, "outside.txt")
	writeFile(t, outside, []byte("synthetic secret"))
	writeFile(t, filepath.Join(rt.dirs.MediaUpload, "real.jpg"), []byte("x"))
	os.Symlink(outside, filepath.Join(rt.dirs.MediaUpload, "to-outside.jpg"))
	os.Symlink("real.jpg", filepath.Join(rt.dirs.MediaUpload, "to-inside.jpg"))
	os.Symlink("..", filepath.Join(rt.dirs.MediaUpload, "parent"))
	os.Symlink(rt.dirs.Store, filepath.Join(rt.dirs.MediaUpload, "store-link"))
	for _, req := range []string{
		"to-outside.jpg", "to-inside.jpg", "parent",
		filepath.Join(rt.dirs.MediaUpload, "parent", "outside.txt"),
		filepath.Join(rt.dirs.MediaUpload, "store-link", sessionDBName),
	} {
		if _, err := rt.media.ReadUpload(req); !errors.Is(err, errMediaNotAllowed) {
			t.Errorf("%q: got %v", req, err)
		}
	}
}

func TestUploadRejectsNonRegularAndHardlinkedFiles(t *testing.T) {
	rt := newTestRuntime(t, 1024)
	os.Mkdir(filepath.Join(rt.dirs.MediaUpload, "folder"), 0o700)
	if err := syscall.Mkfifo(filepath.Join(rt.dirs.MediaUpload, "pipe.ogg"), 0o600); err != nil {
		t.Fatal(err)
	}
	session := filepath.Join(rt.base, "synthetic-session")
	writeFile(t, session, []byte("synthetic session"))
	if err := os.Link(session, filepath.Join(rt.dirs.MediaUpload, "innocent.jpg")); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		for _, name := range []string{"folder", "pipe.ogg", "innocent.jpg"} {
			if _, err := rt.media.ReadUpload(name); !errors.Is(err, errMediaNotAllowed) {
				t.Errorf("%q: got %v", name, err)
			}
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("reading a FIFO blocked")
	}
}

func TestUploadRejectsSessionDatabaseAndSecrets(t *testing.T) {
	rt := newTestRuntime(t, 1024)
	sqliteCopy := append([]byte("SQLite format 3\x00"), bytes.Repeat([]byte{0}, 100)...)
	pem := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic\n-----END OPENSSH PRIVATE KEY-----\n")
	files := map[string][]byte{
		"whatsapp.db": []byte("x"), "messages.db-wal": []byte("x"), ".env": []byte("X=1"), ".env.local": []byte("X=1"),
		"id_ed25519": []byte("x"), "server.key": []byte("x"), "cert.pem": []byte("x"), ".bridge-token": []byte("x"),
		"holiday.jpg": sqliteCopy, "notes.txt": pem,
	}
	for name, data := range files {
		writeFile(t, filepath.Join(rt.dirs.MediaUpload, name), data)
		if _, err := rt.media.ReadUpload(name); !errors.Is(err, errMediaForbidden) {
			t.Errorf("%q: got %v, want errMediaForbidden", name, err)
		}
	}
}

func TestUploadSizeLimit(t *testing.T) {
	rt := newTestRuntime(t, 100)
	writeFile(t, filepath.Join(rt.dirs.MediaUpload, "exact.bin"), bytes.Repeat([]byte("a"), 100))
	writeFile(t, filepath.Join(rt.dirs.MediaUpload, "big.bin"), bytes.Repeat([]byte("a"), 101))
	if _, err := rt.media.ReadUpload("exact.bin"); err != nil {
		t.Fatalf("file exactly at the limit rejected: %v", err)
	}
	if _, err := rt.media.ReadUpload("big.bin"); !errors.Is(err, errMediaTooLarge) {
		t.Fatalf("oversized file: %v", err)
	}
}

func TestUploadPathSwapDuringCheckDetected(t *testing.T) {
	rt := newTestRuntime(t, 1024)
	outside := filepath.Join(rt.base, "outside.txt")
	writeFile(t, outside, []byte("synthetic secret"))
	writeFile(t, filepath.Join(rt.dirs.MediaUpload, "other.jpg"), []byte("other"))
	defer func() { testHookBeforeUploadOpen = func(string) {} }()

	swaps := map[string]func(path string){
		"symlink to outside": func(p string) { os.Remove(p); os.Symlink(outside, p) },
		"symlink to inside":  func(p string) { os.Remove(p); os.Symlink("other.jpg", p) },
		// The inode number may be reused, so os.SameFile cannot always tell;
		// the checks on the opened file must still reject forbidden content.
		"database copy": func(p string) { os.Remove(p); os.WriteFile(p, []byte("SQLite format 3\x00synthetic"), 0o600) },
		"hard link":     func(p string) { os.Remove(p); os.Link(outside, p) },
	}
	for name, swap := range swaps {
		t.Run(name, func(t *testing.T) {
			target := filepath.Join(rt.dirs.MediaUpload, "race.jpg")
			writeFile(t, target, []byte("checked"))
			testHookBeforeUploadOpen = func(string) { swap(target) }
			m, err := rt.media.ReadUpload("race.jpg")
			if err == nil {
				t.Fatalf("swapped file accepted (%d bytes)", len(m.Data))
			}
			os.Remove(target)
		})
	}
}

// --- downloads ----------------------------------------------------------------

func TestDownloadFileNameIsInternal(t *testing.T) {
	chat := "10000000001@s.whatsapp.net"
	for _, original := range []string{"../../etc/cron.d/evil", "/abs/path.pdf", `..\..\win.exe`, "naïve résumé.pdf", "a\x00b.txt", ""} {
		name := downloadFileName("document", chat, "MSG1", original)
		if strings.ContainsAny(name, `/\`+"\x00") || strings.Contains(name, "10000000001") || strings.Contains(name, "evil") || strings.HasPrefix(name, ".") {
			t.Fatalf("unsafe download name %q for %q", name, original)
		}
	}
	if downloadFileName("document", chat, "MSG1", "report.PDF") != downloadFileName("document", chat, "MSG1", "other.pdf") {
		t.Fatal("same message must map to the same file (extension normalised)")
	}
	if downloadFileName("image", chat, "MSG1", "") == downloadFileName("image", chat, "MSG2", "") {
		t.Fatal("different messages must not collide")
	}
}

func TestDownloadWritesPrivateFileExclusively(t *testing.T) {
	rt := newTestRuntime(t, 1024)
	var partialPerm fs.FileMode
	path, err := rt.media.writeDownload("image-test.jpg", func(f *limitedFile) error {
		fi, _ := f.Stat()
		partialPerm = fi.Mode().Perm()
		_, err := f.Write([]byte("synthetic media"))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if partialPerm != 0o600 || perm(t, path) != 0o600 {
		t.Fatalf("temp %o / final %o, want 600", partialPerm, perm(t, path))
	}
	if filepath.Dir(path) != rt.dirs.MediaDownload {
		t.Fatal("download outside the download directory")
	}
	// An existing target is never overwritten.
	if _, err := rt.media.writeDownload("image-test.jpg", func(f *limitedFile) error { _, err := f.Write([]byte("evil")); return err }); err == nil {
		t.Fatal("existing download overwritten")
	}
	if data, _ := os.ReadFile(path); string(data) != "synthetic media" {
		t.Fatal("existing download modified")
	}
	entries, _ := os.ReadDir(rt.dirs.MediaDownload)
	if len(entries) != 1 {
		t.Fatalf("temporary files left behind: %d entries", len(entries))
	}
}

func TestExistingDownloadMustBeRegularFile(t *testing.T) {
	rt := newTestRuntime(t, 1024)
	outside := filepath.Join(rt.base, "outside.txt")
	writeFile(t, outside, []byte("secret"))
	os.Symlink(outside, filepath.Join(rt.dirs.MediaDownload, "image-link.jpg"))
	if _, _, err := rt.media.existingDownload("image-link.jpg"); err == nil {
		t.Fatal("symlink accepted as existing download")
	}
	writeFile(t, filepath.Join(rt.dirs.MediaDownload, "image-ok.jpg"), []byte("x"))
	if path, ok, err := rt.media.existingDownload("image-ok.jpg"); err != nil || !ok || filepath.Dir(path) != rt.dirs.MediaDownload {
		t.Fatalf("existing regular download not reused: %v", err)
	}
}

// countingReader yields zero bytes up to n and records how much was consumed.
type countingReader struct{ n, read int64 }

func (c *countingReader) Read(p []byte) (int, error) {
	if c.read >= c.n {
		return 0, io.EOF
	}
	if rem := c.n - c.read; int64(len(p)) > rem {
		p = p[:rem]
	}
	clear(p)
	c.read += int64(len(p))
	return len(p), nil
}

func TestDownloadAbortsWhileStreaming(t *testing.T) {
	rt := newTestRuntime(t, 100)
	src := &countingReader{n: 64 << 20}
	_, err := rt.media.writeDownload("image-stream.jpg", func(f *limitedFile) error {
		_, err := io.Copy(f, src)
		return err
	})
	if !errors.Is(err, errMediaTooLarge) {
		t.Fatalf("got %v", err)
	}
	if src.read > 1<<20 {
		t.Fatalf("read %d bytes of a 64 MiB stream with a 100 byte limit; must abort early", src.read)
	}
}

func TestDownloadSizeLimitDuringWrite(t *testing.T) {
	rt := newTestRuntime(t, 100)
	writers := map[string]func(f *limitedFile) error{
		"Write":    func(f *limitedFile) error { _, err := io.Copy(f, bytes.NewReader(make([]byte, 1000))); return err },
		"WriteAt":  func(f *limitedFile) error { _, err := f.WriteAt([]byte("x"), 1000); return err },
		"Truncate": func(f *limitedFile) error { return f.Truncate(1000) },
		"decrypted size": func(f *limitedFile) error {
			_, err := f.Write(make([]byte, 120)) // within the encryption margin, above the limit
			return err
		},
	}
	for name, fill := range writers {
		t.Run(name, func(t *testing.T) {
			if _, err := rt.media.writeDownload("big-"+strings.ToLower(strings.ReplaceAll(name, " ", "")), fill); !errors.Is(err, errMediaTooLarge) {
				t.Fatalf("got %v, want errMediaTooLarge", err)
			}
		})
	}
	if entries, _ := os.ReadDir(rt.dirs.MediaDownload); len(entries) != 0 {
		t.Fatalf("%d files left after rejected downloads", len(entries))
	}
}

// --- REST integration ------------------------------------------------------------

func TestSendEndpointEnforcesUploadRules(t *testing.T) {
	rt := newTestRuntime(t, 100)
	s := newTestStore(t, map[string]string{})
	writeFile(t, filepath.Join(rt.dirs.MediaUpload, "ok.jpg"), []byte("x"))
	writeFile(t, filepath.Join(rt.dirs.MediaUpload, "big.jpg"), bytes.Repeat([]byte("x"), 101))
	outside := filepath.Join(rt.base, "secret-marker.txt")
	writeFile(t, outside, []byte("SYNTHETIC-SECRET-CONTENT"))

	token := newTestToken(t)
	mux := http.NewServeMux()
	registerRESTRoutes(mux, nil, s, rt.media, SendPolicy{Mode: SendModeAll}, nil)
	api := &apiClient{t: t, handler: requireBearerToken(token, limitRequestBody(defaultMaxRequestBytes, mux)), token: token}

	cases := map[string]int{
		outside: http.StatusForbidden,
		filepath.Join(rt.dirs.Store, sessionDBName): http.StatusForbidden,
		"missing.jpg": http.StatusNotFound,
		"big.jpg":     http.StatusRequestEntityTooLarge,
	}
	for path, want := range cases {
		rec := api.do(http.MethodPost, "/api/send", `{"recipient":"10000000009","media_path":"`+path+`"}`, true)
		if rec.Code != want {
			t.Errorf("%s: status %d, want %d", filepath.Base(path), rec.Code, want)
		}
		if strings.Contains(rec.Body.String(), "SYNTHETIC-SECRET-CONTENT") || strings.Contains(rec.Body.String(), rt.base) || strings.Contains(rec.Body.String(), token) {
			t.Error("error response leaks file content, paths or token")
		}
	}
	// A valid upload passes validation and only fails because no client is connected.
	rec := api.do(http.MethodPost, "/api/send", `{"recipient":"10000000009","media_path":"ok.jpg"}`, true)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "Not connected") {
		t.Fatalf("valid upload: %d %s", rec.Code, rec.Body)
	}
}

func TestDownloadEndpointRejectsOversizedMediaBeforeDownload(t *testing.T) {
	rt := newTestRuntime(t, 100)
	s := newTestStore(t, map[string]string{envChatSyncMode: "allowlist", envChatAllowlist: chatA})
	seedChatName(t, s, chatA)
	if err := s.StoreMessage("BIG1", chatA, "x", "", time.Unix(1, 0), false, "document", "../../evil.pdf",
		"https://example.invalid/x", []byte{1}, []byte{1}, []byte{1}, 10_000); err != nil {
		t.Fatal(err)
	}
	token := newTestToken(t)
	mux := http.NewServeMux()
	registerRESTRoutes(mux, nil, s, rt.media, SendPolicy{}, nil) // nil client: a real download attempt would panic
	api := &apiClient{t: t, handler: requireBearerToken(token, mux), token: token}
	rec := api.do(http.MethodPost, "/api/download", `{"message_id":"BIG1","chat_jid":"`+chatA+`"}`, true)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if entries, _ := os.ReadDir(rt.dirs.MediaDownload); len(entries) != 0 {
		t.Fatal("file created for rejected download")
	}
}
