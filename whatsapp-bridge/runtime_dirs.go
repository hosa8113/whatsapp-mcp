package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	envStoreDir           = "WHATSAPP_STORE_DIR"
	envMessagesDir        = "WHATSAPP_MESSAGES_DIR"
	envMediaDownloadDir   = "WHATSAPP_MEDIA_DOWNLOAD_DIR"
	envMediaUploadDir     = "WHATSAPP_MEDIA_UPLOAD_DIR"
	envMaxRequestBytes    = "WHATSAPP_BRIDGE_MAX_REQUEST_BYTES"
	envMaxUploadBytes     = "WHATSAPP_MEDIA_MAX_UPLOAD_BYTES"
	envMaxDownloadBytes   = "WHATSAPP_MEDIA_MAX_DOWNLOAD_BYTES"
	envMaxConcurrentMedia = "WHATSAPP_MEDIA_MAX_CONCURRENT"

	defaultMaxConcurrentMedia = 2
	defaultStoreDir           = "store"
	defaultMediaDownload      = "media/downloads"
	defaultMediaUpload        = "media/uploads"

	// JSON bodies only carry paths and text (WhatsApp text is limited to
	// 65536 characters; JSON escaping can need up to 6 bytes per character).
	defaultMaxRequestBytes = 512 << 10
	minMaxRequestBytes     = 1 << 10
	maxMaxRequestBytes     = 16 << 20
	// Media is held in memory for upload, so the default bounds RAM usage.
	defaultMaxMediaBytes = 64 << 20
	maxMaxMediaBytes     = 1 << 30

	sessionDBName  = "whatsapp.db"
	messagesDBName = "messages.db"
)

// sqliteSidecarSuffixes are files SQLite creates next to a database.
var sqliteSidecarSuffixes = []string{"-wal", "-shm", "-journal"}

// RuntimeDirs are the absolute, non-overlapping runtime directories.
//
// Without WHATSAPP_MESSAGES_DIR, Messages equals Store (legacy layout: both
// databases in one directory). With it, Messages is a separate directory
// that can be mounted read-only into the MCP server without exposing the
// session keys in Store.
type RuntimeDirs struct {
	Store         string // session (whatsapp.db); also messages.db in the legacy layout
	Messages      string // message database (messages.db)
	MediaDownload string // media downloaded from WhatsApp
	MediaUpload   string // the only directory files may be sent from

	separateMessages bool // WHATSAPP_MESSAGES_DIR is set
}

// SeparateMessages reports whether messages.db lives outside the store directory.
func (d RuntimeDirs) SeparateMessages() bool { return d.separateMessages }

// Limits bounds request and media sizes in bytes.
type Limits struct {
	MaxRequestBytes  int64
	MaxUploadBytes   int64
	MaxDownloadBytes int64
	// Parallel media uploads/downloads; bounds memory to about
	// MaxConcurrentMedia x MaxUploadBytes.
	MaxConcurrentMedia int64
}

// loadRuntimeDirs resolves the directory settings. Relative paths are
// resolved against the bridge's working directory.
func loadRuntimeDirs(getenv func(string) string) (RuntimeDirs, error) {
	var d RuntimeDirs
	targets := []struct {
		env, def string
		dst      *string
	}{
		{envStoreDir, defaultStoreDir, &d.Store},
		{envMessagesDir, "", &d.Messages},
		{envMediaDownloadDir, defaultMediaDownload, &d.MediaDownload},
		{envMediaUploadDir, defaultMediaUpload, &d.MediaUpload},
	}
	for _, t := range targets {
		raw := getenv(t.env)
		if raw == "" {
			raw = t.def
		}
		if raw == "" {
			continue // WHATSAPP_MESSAGES_DIR unset: legacy layout
		}
		if strings.IndexFunc(raw, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return RuntimeDirs{}, fmt.Errorf("%s contains control characters", t.env)
		}
		// The database directories are embedded in SQLite file: URIs.
		if (t.env == envStoreDir || t.env == envMessagesDir) && strings.ContainsAny(raw, "?#") {
			return RuntimeDirs{}, fmt.Errorf("%s must not contain '?' or '#'", t.env)
		}
		abs, err := filepath.Abs(raw)
		if err != nil {
			return RuntimeDirs{}, fmt.Errorf("%s cannot be resolved", t.env)
		}
		if filepath.Dir(abs) == abs {
			return RuntimeDirs{}, fmt.Errorf("%s must not be a filesystem root", t.env)
		}
		*t.dst = abs
	}
	if d.Messages == "" {
		d.Messages = d.Store
	} else {
		d.separateMessages = true
	}
	if err := checkNoOverlap(d); err != nil {
		return RuntimeDirs{}, err
	}
	return d, nil
}

func (d RuntimeDirs) named() []struct{ env, path string } {
	named := []struct{ env, path string }{{envStoreDir, d.Store}}
	if d.separateMessages {
		named = append(named, struct{ env, path string }{envMessagesDir, d.Messages})
	}
	return append(named,
		struct{ env, path string }{envMediaDownloadDir, d.MediaDownload},
		struct{ env, path string }{envMediaUploadDir, d.MediaUpload},
	)
}

// checkNoOverlap rejects equal or nested runtime directories, e.g. an upload
// directory inside the store directory would allow sending the session, and
// a messages directory containing the store directory would expose the
// session to everything that may read the message database.
func checkNoOverlap(d RuntimeDirs) error {
	dirs := d.named()
	for i := range dirs {
		for j := i + 1; j < len(dirs); j++ {
			if isWithin(dirs[i].path, dirs[j].path) || isWithin(dirs[j].path, dirs[i].path) {
				return fmt.Errorf("%s and %s must be separate, non-nested directories", dirs[i].env, dirs[j].env)
			}
		}
	}
	return nil
}

// isWithin reports whether path equals dir or lies inside it.
func isWithin(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func loadLimits(getenv func(string) string) (Limits, error) {
	parse := func(env string, def, min, max int64) (int64, error) {
		raw := getenv(env)
		if raw == "" {
			return def, nil
		}
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < min || v > max {
			return 0, fmt.Errorf("%s must be an integer between %d and %d (bytes)", env, min, max)
		}
		return v, nil
	}
	var l Limits
	var err error
	if l.MaxRequestBytes, err = parse(envMaxRequestBytes, defaultMaxRequestBytes, minMaxRequestBytes, maxMaxRequestBytes); err != nil {
		return Limits{}, err
	}
	if l.MaxUploadBytes, err = parse(envMaxUploadBytes, defaultMaxMediaBytes, 1, maxMaxMediaBytes); err != nil {
		return Limits{}, err
	}
	if l.MaxDownloadBytes, err = parse(envMaxDownloadBytes, defaultMaxMediaBytes, 1, maxMaxMediaBytes); err != nil {
		return Limits{}, err
	}
	if l.MaxConcurrentMedia, err = parse(envMaxConcurrentMedia, defaultMaxConcurrentMedia, 1, 16); err != nil {
		return Limits{}, err
	}
	return l, nil
}

// preparedDirs holds directory handles whose path boundary is enforced by
// the kernel on every access (os.Root, openat-based).
type preparedDirs struct {
	Store, MediaDownload, MediaUpload *os.Root
	Messages                          *os.Root // nil in the legacy layout (Store is used)
}

func (p *preparedDirs) Close() {
	for _, r := range []*os.Root{p.Store, p.Messages, p.MediaDownload, p.MediaUpload} {
		if r != nil {
			r.Close()
		}
	}
}

// messagesRoot is the directory handle that contains messages.db.
func (p *preparedDirs) messagesRoot() *os.Root {
	if p.Messages != nil {
		return p.Messages
	}
	return p.Store
}

// prepareRuntimeDirs creates the runtime directories with 0700, verifies
// owner, type and permissions, tightens permissions of exactly these
// directories (never recursively), rejects symlinks and opens them. It
// creates or changes no file inside them; the database files follow in
// prepareDatabaseFiles, after the session lock. Returned warnings contain no
// paths of personal data.
func prepareRuntimeDirs(d RuntimeDirs) (*preparedDirs, []string, error) {
	var warnings []string
	for _, nd := range d.named() {
		w, err := ensurePrivateDir(nd.env, nd.path)
		if err != nil {
			return nil, warnings, err
		}
		if w != "" {
			warnings = append(warnings, w)
		}
	}

	// Re-check overlap on the real paths (symlinked parent directories).
	real := RuntimeDirs{separateMessages: d.separateMessages}
	for _, p := range []struct {
		src string
		dst *string
	}{{d.Store, &real.Store}, {d.Messages, &real.Messages}, {d.MediaDownload, &real.MediaDownload}, {d.MediaUpload, &real.MediaUpload}} {
		r, err := filepath.EvalSymlinks(p.src)
		if err != nil {
			return nil, warnings, fmt.Errorf("cannot resolve runtime directory: %s", osErrorKind(err))
		}
		*p.dst = r
	}
	if err := checkNoOverlap(real); err != nil {
		return nil, warnings, fmt.Errorf("runtime directories overlap after resolving symlinks: %v", err)
	}

	p := &preparedDirs{}
	var err error
	if p.Store, err = os.OpenRoot(d.Store); err == nil {
		if p.MediaDownload, err = os.OpenRoot(d.MediaDownload); err == nil {
			if p.MediaUpload, err = os.OpenRoot(d.MediaUpload); err == nil && d.separateMessages {
				p.Messages, err = os.OpenRoot(d.Messages)
			}
		}
	}
	if err != nil {
		p.Close()
		return nil, warnings, fmt.Errorf("cannot open runtime directory: %s", osErrorKind(err))
	}

	// Existing databases are never moved, copied or replaced. In the
	// separate layout, a message database left in the store directory or a
	// session in the messages directory stops the bridge before any file is
	// created.
	if d.separateMessages {
		for _, misplaced := range []struct {
			root     *os.Root
			db, what string
		}{
			{p.Store, messagesDBName, fmt.Sprintf("%s found in %s while %s is set; existing data is never moved automatically (move it manually or unset %s)", messagesDBName, envStoreDir, envMessagesDir, envMessagesDir)},
			{p.Messages, sessionDBName, fmt.Sprintf("%s found in %s; the session must never be stored in the messages directory", sessionDBName, envMessagesDir)},
		} {
			for _, name := range append([]string{misplaced.db}, sidecars(misplaced.db)...) {
				if _, err := misplaced.root.Lstat(name); err == nil || !errors.Is(err, fs.ErrNotExist) {
					p.Close()
					return nil, warnings, errors.New(misplaced.what)
				}
			}
		}
	}
	return p, warnings, nil
}

// prepareDatabaseFiles verifies the database files and their SQLite
// sidecars, tightens their permissions and pre-creates missing databases.
// It changes session data and therefore runs only under the session lock.
func (p *preparedDirs) prepareDatabaseFiles() ([]string, error) {
	var warnings []string
	for _, db := range []struct {
		root *os.Root
		name string
	}{{p.Store, sessionDBName}, {p.messagesRoot(), messagesDBName}} {
		for _, name := range append([]string{db.name}, sidecars(db.name)...) {
			w, err := ensurePrivateFile(db.root, name, name == db.name)
			if err != nil {
				return warnings, err
			}
			if w != "" {
				warnings = append(warnings, w)
			}
		}
	}
	return warnings, nil
}

func sidecars(db string) []string {
	out := make([]string, 0, len(sqliteSidecarSuffixes))
	for _, s := range sqliteSidecarSuffixes {
		out = append(out, db+s)
	}
	return out
}

func ensurePrivateDir(label, path string) (string, error) {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return "", fmt.Errorf("cannot create %s: %s", label, osErrorKind(err))
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("cannot inspect %s: %s", label, osErrorKind(err))
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return "", fmt.Errorf("%s must not be a symlink", label)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%s is not a directory", label)
	}
	if owned, supported := ownedByCurrentUser(fi); supported && !owned {
		return "", fmt.Errorf("%s is not owned by the current user", label)
	}
	if !unixPermissionsEnforced || fi.Mode().Perm()&0o077 == 0 {
		return "", nil
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return "", fmt.Errorf("cannot restrict permissions of %s: %s", label, osErrorKind(err))
	}
	if fi, err = os.Lstat(path); err != nil || fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s: filesystem does not enforce Unix permissions (use a Linux filesystem, not a Windows drive mounted in WSL)", label)
	}
	return fmt.Sprintf("%s permissions were too open and have been set to 0700", label), nil
}

// ensurePrivateFile verifies a file in the store directory. Missing database
// files are pre-created with 0600 so SQLite inherits these permissions for
// its WAL/SHM/journal files.
func ensurePrivateFile(root *os.Root, name string, create bool) (string, error) {
	fi, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		if !create {
			return "", nil
		}
		f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return "", fmt.Errorf("cannot create %s: %s", name, osErrorKind(err))
		}
		f.Close()
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("cannot inspect %s: %s", name, osErrorKind(err))
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return "", fmt.Errorf("%s must not be a symlink", name)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", name)
	}
	if owned, supported := ownedByCurrentUser(fi); supported && !owned {
		return "", fmt.Errorf("%s is not owned by the current user", name)
	}
	if n, supported := linkCount(fi); supported && n > 1 {
		return "", fmt.Errorf("%s must not have additional hard links", name)
	}
	if !unixPermissionsEnforced || fi.Mode().Perm()&0o077 == 0 {
		return "", nil
	}
	if err := root.Chmod(name, 0o600); err != nil {
		return "", fmt.Errorf("cannot restrict permissions of %s: %s", name, osErrorKind(err))
	}
	if fi, err = root.Lstat(name); err != nil || fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s: filesystem does not enforce Unix permissions", name)
	}
	return fmt.Sprintf("%s permissions were too open and have been set to 0600", name), nil
}

// osErrorKind describes an OS error without its text, which contains paths.
func osErrorKind(err error) string {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	case errors.Is(err, fs.ErrNotExist):
		return "does not exist"
	case errors.Is(err, fs.ErrExist):
		return "already exists"
	default:
		return "i/o error"
	}
}
