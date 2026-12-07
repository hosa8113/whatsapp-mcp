//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// writeTokenFile creates a synthetic token file with the given mode.
func writeTokenFile(t *testing.T, dir, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, "bridge_token")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// assertTokenFileError checks that err exists, names the variable and
// contains neither the token nor the file path.
func assertTokenFileError(t *testing.T, err error, want string, secrets ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted, want error containing %q", want)
	}
	msg := err.Error()
	if !strings.Contains(msg, envBridgeTokenFile) || !strings.Contains(msg, want) {
		t.Fatalf("error %q does not name %s / %q", msg, envBridgeTokenFile, want)
	}
	for _, s := range secrets {
		if s != "" && strings.Contains(msg, s) {
			t.Fatalf("error %q leaks %q", msg, s)
		}
	}
}

func fileEnv(path string) func(string) string {
	return envMap(map[string]string{envBridgeTokenFile: path})
}

func TestTokenFileValid(t *testing.T) {
	token := newTestToken(t)
	for name, c := range map[string]struct {
		content string
		mode    os.FileMode
	}{
		"0600":             {token, 0o600},
		"0400":             {token, 0o400},
		"trailing newline": {token + "\n", 0o600},
	} {
		t.Run(name, func(t *testing.T) {
			path := writeTokenFile(t, t.TempDir(), c.content, c.mode)
			got, err := loadBridgeToken(fileEnv(path))
			if err != nil || got != token {
				t.Fatalf("got %d chars, err %v", len(got), err)
			}
			cfg, err := loadConfig(fileEnv(path))
			if err != nil || cfg.Token != token {
				t.Fatalf("loadConfig with token file: %v", err)
			}
		})
	}
}

func TestTokenFileSymlinkedParentDirectoryIsAllowed(t *testing.T) {
	// Secret mounts may sit below symlinked directories; only the file itself
	// must not be a symlink.
	base := t.TempDir()
	real := filepath.Join(base, "real")
	os.Mkdir(real, 0o700)
	token := newTestToken(t)
	writeTokenFile(t, real, token, 0o600)
	os.Symlink(real, filepath.Join(base, "link"))
	if got, err := loadBridgeToken(fileEnv(filepath.Join(base, "link", "bridge_token"))); err != nil || got != token {
		t.Fatalf("token below symlinked directory: %v", err)
	}
}

func TestTokenFileInvalidContent(t *testing.T) {
	token := newTestToken(t)
	cases := map[string]struct{ content, want string }{
		"empty":              {"", "empty"},
		"only newline":       {"\n", "empty"},
		"two newlines":       {token + "\n\n", "invalid characters"},
		"crlf":               {token + "\r\n", "invalid characters"},
		"embedded newline":   {token[:32] + "\n" + token[32:], "invalid characters"},
		"leading space":      {" " + token, "invalid characters"},
		"control character":  {token + "\x00", "invalid characters"},
		"too short":          {token[:31], "at least"},
		"placeholder":        {"replace-me-with-a-real-random-token-value", "placeholder"},
		"too little variety": {strings.Repeat("ab", 32), "variety"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			_, err := loadBridgeToken(fileEnv(writeTokenFile(t, dir, c.content, 0o600)))
			assertTokenFileError(t, err, c.want, dir, token)
		})
	}
}

func TestTokenFileTooLarge(t *testing.T) {
	dir := t.TempDir()
	content := newTestToken(t) + strings.Repeat("a", maxTokenFileBytes)
	_, err := loadBridgeToken(fileEnv(writeTokenFile(t, dir, content, 0o600)))
	assertTokenFileError(t, err, "larger than", dir)
}

func TestTokenFileMissingOrInvalidPath(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]struct{ path, want string }{
		"missing":       {filepath.Join(dir, "absent"), "does not exist"},
		"relative":      {"secrets/bridge_token", "absolute path"},
		"control chars": {dir + "/token\n", "control characters"},
		"directory":     {dir, "regular file"},
		"device":        {"/dev/null", "regular file"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := loadBridgeToken(fileEnv(c.path))
			assertTokenFileError(t, err, c.want, dir)
		})
	}
}

func TestTokenFileInsecurePermissions(t *testing.T) {
	token := newTestToken(t)
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644, 0o660, 0o606, 0o700 | 0o020} {
		dir := t.TempDir()
		_, err := loadBridgeToken(fileEnv(writeTokenFile(t, dir, token, mode)))
		assertTokenFileError(t, err, "group or others", dir, token)
	}
}

func TestTokenFileSymlinkRejected(t *testing.T) {
	dir := t.TempDir()
	target := writeTokenFile(t, dir, newTestToken(t), 0o600)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	_, err := loadBridgeToken(fileEnv(link))
	assertTokenFileError(t, err, "symlink", dir)
}

func TestTokenFileHardlinkRejected(t *testing.T) {
	dir := t.TempDir()
	target := writeTokenFile(t, dir, newTestToken(t), 0o600)
	if err := os.Link(target, filepath.Join(dir, "second")); err != nil {
		t.Fatal(err)
	}
	_, err := loadBridgeToken(fileEnv(target))
	assertTokenFileError(t, err, "hard link", dir)
}

func TestTokenFileFIFORejectedWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := loadBridgeToken(fileEnv(fifo)); done <- err }()
	select {
	case err := <-done:
		assertTokenFileError(t, err, "regular file", dir)
	case <-time.After(5 * time.Second):
		t.Fatal("reading a FIFO blocked")
	}
}

// fakeFileInfo carries a synthetic Stat_t, e.g. a foreign owner, which a
// non-root test cannot create on disk.
type fakeFileInfo struct {
	os.FileInfo
	st *syscall.Stat_t
}

func (f fakeFileInfo) Sys() any { return f.st }

func TestTokenFileForeignOwnerRejected(t *testing.T) {
	path := writeTokenFile(t, t.TempDir(), newTestToken(t), 0o600)
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	st := *fi.Sys().(*syscall.Stat_t)
	if err := checkTokenFileInfo(fakeFileInfo{fi, &st}); err != nil {
		t.Fatalf("own file rejected: %v", err)
	}
	for _, uid := range []uint32{0, uint32(os.Getuid()) + 1} {
		if uid == uint32(os.Getuid()) {
			continue
		}
		foreign := st
		foreign.Uid = uid
		assertTokenFileError(t, checkTokenFileInfo(fakeFileInfo{fi, &foreign}), "not owned", path)
	}
}

func TestTokenFileSwapBetweenCheckAndOpenDetected(t *testing.T) {
	dir := t.TempDir()
	path := writeTokenFile(t, dir, newTestToken(t), 0o600)
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte(newTestToken(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	old := testHookBeforeTokenOpen
	t.Cleanup(func() { testHookBeforeTokenOpen = old })
	testHookBeforeTokenOpen = func() { os.Rename(other, path) }
	_, err := loadBridgeToken(fileEnv(path))
	assertTokenFileError(t, err, "replaced", dir)

	// Swapped for a symlink: O_NOFOLLOW refuses to open it
	path2 := writeTokenFile(t, t.TempDir(), newTestToken(t), 0o600)
	target := writeTokenFile(t, t.TempDir(), newTestToken(t), 0o600)
	testHookBeforeTokenOpen = func() { os.Remove(path2); os.Symlink(target, path2) }
	if _, err := loadBridgeToken(fileEnv(path2)); err == nil {
		t.Fatal("symlink swapped in before open was followed")
	}
}

func TestTokenSourcesAreExclusive(t *testing.T) {
	token := newTestToken(t)
	path := writeTokenFile(t, t.TempDir(), token, 0o600)
	_, err := loadConfig(envMap(map[string]string{envBridgeToken: token, envBridgeTokenFile: path}))
	if err == nil || !strings.Contains(err.Error(), "not both") || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), path) {
		t.Fatalf("both sources accepted or error leaks: %v", err)
	}
	// Also when the file is unusable: the conflict is reported first
	if _, err := loadConfig(envMap(map[string]string{envBridgeToken: token, envBridgeTokenFile: "/nonexistent"})); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("conflict not reported: %v", err)
	}
	// Environment variable alone keeps working
	if cfg, err := loadConfig(envMap(map[string]string{envBridgeToken: token})); err != nil || cfg.Token != token {
		t.Fatalf("WHATSAPP_BRIDGE_TOKEN no longer supported: %v", err)
	}
	// Neither: both variables are named
	_, err = loadConfig(envMap(map[string]string{}))
	if err == nil || !strings.Contains(err.Error(), envBridgeToken) || !strings.Contains(err.Error(), envBridgeTokenFile) {
		t.Fatalf("missing token error: %v", err)
	}
}
