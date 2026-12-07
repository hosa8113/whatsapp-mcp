package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	errMediaNotAllowed = errors.New("media file must be a regular file directly inside the upload directory")
	errMediaForbidden  = errors.New("media file looks like a database, session or key file and is never sent")
	errMediaNotFound   = errors.New("media file not found in the upload directory")
	errMediaTooLarge   = errors.New("media file exceeds the configured size limit")
)

var safeExtension = regexp.MustCompile(`^[A-Za-z0-9]{1,10}$`)

// testHookBeforeUploadOpen lets tests swap the path between inspection and
// opening to verify that the race is detected. No-op in production.
var testHookBeforeUploadOpen = func(name string) {}

// Name patterns that must never be sent, even if placed in the upload directory.
var forbiddenUploadSuffixes = []string{
	".db", ".sqlite", ".sqlite3", "-wal", "-shm", "-journal",
	".key", ".pem", ".p12", ".pfx", ".jks", ".keystore",
}

var forbiddenUploadNames = map[string]bool{
	"id_rsa": true, "id_ecdsa": true, "id_ed25519": true, ".bridge-token": true,
}

// MediaDirs gives handlers kernel-enforced access to the media directories.
type MediaDirs struct {
	Upload, Download   *os.Root
	MaxUploadBytes     int64
	MaxDownloadBytes   int64
	uploadDirAbs       string
	uploadDirReal      string
	downloadDirAbsPath string
	slots              chan struct{}
}

// tryAcquire reserves one of the parallel media operation slots without
// waiting; callers answer 503 when none is free.
func (m *MediaDirs) tryAcquire() bool {
	select {
	case m.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (m *MediaDirs) release() { <-m.slots }

func newMediaDirs(dirs RuntimeDirs, prepared *preparedDirs, limits Limits) *MediaDirs {
	real, err := filepath.EvalSymlinks(dirs.MediaUpload)
	if err != nil {
		real = dirs.MediaUpload
	}
	return &MediaDirs{
		Upload:             prepared.MediaUpload,
		Download:           prepared.MediaDownload,
		MaxUploadBytes:     limits.MaxUploadBytes,
		MaxDownloadBytes:   limits.MaxDownloadBytes,
		uploadDirAbs:       dirs.MediaUpload,
		uploadDirReal:      real,
		downloadDirAbsPath: dirs.MediaDownload,
		slots:              make(chan struct{}, max(limits.MaxConcurrentMedia, 1)),
	}
}

// UploadedMedia is a validated file read from the upload directory.
type UploadedMedia struct {
	Name string
	Data []byte
}

// uploadName maps a requested media path to a single file name inside the
// upload directory. Absolute paths must point directly into the upload
// directory; relative paths must be a bare file name.
func (m *MediaDirs) uploadName(requested string) (string, error) {
	if requested == "" || strings.IndexFunc(requested, unicode.IsControl) >= 0 || !utf8.ValidString(requested) {
		return "", errMediaNotAllowed
	}
	name := requested
	if filepath.IsAbs(requested) {
		dir, base := filepath.Split(filepath.Clean(requested))
		dir = filepath.Clean(dir)
		if dir != m.uploadDirAbs && dir != m.uploadDirReal {
			return "", errMediaNotAllowed
		}
		name = base
	}
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) || len(name) > 255 {
		return "", errMediaNotAllowed
	}
	return name, nil
}

func forbiddenUploadName(name string) bool {
	lower := strings.ToLower(name)
	if forbiddenUploadNames[lower] || lower == ".env" || strings.HasPrefix(lower, ".env.") {
		return true
	}
	for _, s := range forbiddenUploadSuffixes {
		if strings.HasSuffix(lower, s) {
			return true
		}
	}
	return false
}

// forbiddenUploadContent detects SQLite databases and private keys by content.
func forbiddenUploadContent(head []byte) bool {
	if bytes.HasPrefix(head, []byte("SQLite format 3\x00")) {
		return true
	}
	return bytes.Contains(head, []byte("-----BEGIN")) && bytes.Contains(head, []byte("PRIVATE KEY-----"))
}

// ReadUpload opens a file through the upload root (no escape via "..",
// absolute paths or symlinks pointing outside), rejects symlinks inside the
// directory, hard links, non-regular files and oversized files, and checks
// that the opened object is the directory entry that was inspected.
func (m *MediaDirs) ReadUpload(requested string) (*UploadedMedia, error) {
	name, err := m.uploadName(requested)
	if err != nil {
		return nil, err
	}
	if forbiddenUploadName(name) {
		return nil, errMediaForbidden
	}
	entry, err := m.Upload.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errMediaNotFound
	}
	if err != nil || !entry.Mode().IsRegular() {
		return nil, errMediaNotAllowed
	}

	testHookBeforeUploadOpen(name)
	f, err := m.Upload.OpenFile(name, os.O_RDONLY|uploadOpenFlags, 0)
	if err != nil {
		return nil, errMediaNotAllowed
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(entry, opened) {
		return nil, errMediaNotAllowed
	}
	if n, supported := linkCount(opened); supported && n != 1 {
		return nil, errMediaNotAllowed
	}
	if opened.Size() > m.MaxUploadBytes {
		return nil, errMediaTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, m.MaxUploadBytes+1))
	if err != nil {
		return nil, errMediaNotAllowed
	}
	if int64(len(data)) > m.MaxUploadBytes {
		return nil, errMediaTooLarge
	}
	if forbiddenUploadContent(data[:min(len(data), 4096)]) {
		return nil, errMediaForbidden
	}
	return &UploadedMedia{Name: name, Data: data}, nil
}

// mediaErrorStatus maps media errors to HTTP status codes.
func mediaErrorStatus(err error) int {
	switch {
	case errors.Is(err, errMediaTooLarge):
		return 413
	case errors.Is(err, context.DeadlineExceeded):
		return 504
	case errors.Is(err, context.Canceled):
		return 503
	case errors.Is(err, errMediaNotFound):
		return 404
	case errors.Is(err, errMediaForbidden), errors.Is(err, errMediaNotAllowed):
		return 403
	default:
		return 500
	}
}

// downloadFileName derives an internal file name. Neither the chat JID nor
// the sender-supplied file name is used as a path component.
func downloadFileName(mediaType, chatJID, messageID, originalName string) string {
	sum := sha256.Sum256([]byte(chatJID + "\x00" + messageID))
	ext := ""
	switch mediaType {
	case "image":
		ext = ".jpg"
	case "video":
		ext = ".mp4"
	case "audio":
		ext = ".ogg"
	default:
		base := filepath.Base(strings.ReplaceAll(originalName, `\`, "/"))
		if e := strings.TrimPrefix(filepath.Ext(base), "."); safeExtension.MatchString(e) {
			ext = "." + strings.ToLower(e)
		} else {
			ext = ".bin"
		}
	}
	return mediaType + "-" + hex.EncodeToString(sum[:16]) + ext
}

// existingDownload returns the absolute path if name already exists as a
// regular, non-linked file written earlier for the same message.
func (m *MediaDirs) existingDownload(name string) (string, bool, error) {
	fi, err := m.Download.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil || !fi.Mode().IsRegular() {
		return "", false, fmt.Errorf("download target is not a regular file")
	}
	if n, supported := linkCount(fi); supported && n != 1 {
		return "", false, fmt.Errorf("download target has additional hard links")
	}
	return filepath.Join(m.downloadDirAbsPath, name), true, nil
}

// writeDownload streams into a new 0600 temp file and publishes it under
// name with link(2), which fails instead of overwriting an existing file.
func (m *MediaDirs) writeDownload(name string, fill func(f *limitedFile) error) (string, error) {
	var rnd [12]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	tmp := ".partial-" + hex.EncodeToString(rnd[:])
	f, err := m.Download.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("cannot create download file: %s", osErrorKind(err))
	}
	defer m.Download.Remove(tmp)

	// Encrypted media carries up to 16 bytes padding and a 10-byte MAC.
	lf := &limitedFile{f: f, max: m.MaxDownloadBytes + 64}
	err = fill(lf)
	if err == nil {
		var fi os.FileInfo
		if fi, err = f.Stat(); err == nil && fi.Size() > m.MaxDownloadBytes {
			err = errMediaTooLarge
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	if err := m.Download.Link(tmp, name); err != nil {
		return "", fmt.Errorf("cannot publish download file: %s", osErrorKind(err))
	}
	return filepath.Join(m.downloadDirAbsPath, name), nil
}

// cleanupPartials removes temporary ".partial-*" files left in the download
// directory by an interrupted download. Only regular files with that prefix
// are touched. It returns the number of removed files.
func (m *MediaDirs) cleanupPartials() int {
	dir, err := m.Download.Open(".")
	if err != nil {
		return 0
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".partial-") || !e.Type().IsRegular() {
			continue
		}
		if m.Download.Remove(e.Name()) == nil {
			removed++
		}
	}
	return removed
}

// limitedFile implements whatsmeow.File and fails writes beyond max. It
// deliberately has no ReadFrom/WriteTo, so io.Copy goes through Write.
type limitedFile struct {
	f   *os.File
	max int64
}

func (l *limitedFile) Read(p []byte) (int, error)              { return l.f.Read(p) }
func (l *limitedFile) ReadAt(p []byte, off int64) (int, error) { return l.f.ReadAt(p, off) }
func (l *limitedFile) Seek(off int64, whence int) (int64, error) {
	return l.f.Seek(off, whence)
}
func (l *limitedFile) Stat() (os.FileInfo, error) { return l.f.Stat() }

func (l *limitedFile) Write(p []byte) (int, error) {
	pos, err := l.f.Seek(0, io.SeekCurrent)
	if err != nil {
		return 0, err
	}
	if pos+int64(len(p)) > l.max {
		return 0, errMediaTooLarge
	}
	return l.f.Write(p)
}

func (l *limitedFile) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 || off+int64(len(p)) > l.max {
		return 0, errMediaTooLarge
	}
	return l.f.WriteAt(p, off)
}

func (l *limitedFile) Truncate(size int64) error {
	if size > l.max {
		return errMediaTooLarge
	}
	return l.f.Truncate(size)
}
