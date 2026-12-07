"""Access to files that may be sent through WhatsApp.

Only regular files directly inside WHATSAPP_MEDIA_UPLOAD_DIR are accepted.
Files are opened relative to a descriptor of the upload directory with
O_NOFOLLOW, and all checks (type, hard links, size, content) are made on the
opened descriptor, so a path swapped after the check cannot be used. The
bridge repeats these checks independently; this module only fails early and
provides the descriptor for ffmpeg.

Error messages never contain file contents or paths outside the upload
directory.
"""

import contextlib
import os
import secrets
import stat
from dataclasses import dataclass
from typing import Iterator, Tuple

import audio
from config import load_max_upload_bytes, resolve_media_upload_dir

# Same rules as forbiddenUploadName/forbiddenUploadContent in the bridge.
_FORBIDDEN_SUFFIXES = (
    ".db", ".sqlite", ".sqlite3", "-wal", "-shm", "-journal",
    ".key", ".pem", ".p12", ".pfx", ".jks", ".keystore",
)
_FORBIDDEN_NAMES = frozenset({"id_rsa", "id_ecdsa", "id_ed25519", ".bridge-token"})
_SQLITE_MAGIC = b"SQLite format 3\x00"

TEMP_AUDIO_PREFIX = ".mcp-audio-"
AUDIO_CONVERSION_TIMEOUT_SECONDS = 120


class MediaFileError(Exception):
    """A media file was rejected. The message is safe to show to the client."""


NOT_ALLOWED = "media file must be a regular file directly inside WHATSAPP_MEDIA_UPLOAD_DIR"
FORBIDDEN = "media file looks like a database, session or key file and is never sent"
NOT_FOUND = "media file not found in WHATSAPP_MEDIA_UPLOAD_DIR"
TOO_LARGE = "media file exceeds WHATSAPP_MEDIA_MAX_UPLOAD_BYTES"


@dataclass(frozen=True)
class CheckedUpload:
    name: str
    path: str  # absolute path inside the upload directory, as sent to the bridge
    size: int


def _require_platform_support() -> None:
    if not (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY") and os.open in os.supports_dir_fd):
        raise MediaFileError("secure media file access is not supported on this platform")


def upload_name(requested: str, upload_dir: str) -> str:
    """Map a requested path to a single file name inside the upload directory."""
    if not isinstance(requested, str) or not requested or any(ord(c) < 0x20 or ord(c) == 0x7F for c in requested):
        raise MediaFileError(NOT_ALLOWED)
    name = requested
    if os.path.isabs(requested):
        directory, name = os.path.split(os.path.normpath(requested))
        if directory not in (upload_dir, os.path.realpath(upload_dir)):
            raise MediaFileError(NOT_ALLOWED)
    try:
        encoded = name.encode("utf-8")
    except UnicodeEncodeError:
        raise MediaFileError(NOT_ALLOWED) from None
    if name in ("", ".", "..") or "/" in name or "\\" in name or len(encoded) > 255:
        raise MediaFileError(NOT_ALLOWED)
    return name


def forbidden_name(name: str) -> bool:
    lower = name.lower()
    return (
        lower in _FORBIDDEN_NAMES
        or lower == ".env"
        or lower.startswith(".env.")
        or lower.endswith(_FORBIDDEN_SUFFIXES)
    )


def forbidden_content(head: bytes) -> bool:
    if head.startswith(_SQLITE_MAGIC):
        return True
    return b"-----BEGIN" in head and b"PRIVATE KEY-----" in head


@contextlib.contextmanager
def _upload_dir_fd(upload_dir: str) -> Iterator[int]:
    try:
        fd = os.open(upload_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise MediaFileError("WHATSAPP_MEDIA_UPLOAD_DIR is missing, not a directory or a symlink") from None
    try:
        st = os.fstat(fd)
        if st.st_uid != os.getuid():
            raise MediaFileError("WHATSAPP_MEDIA_UPLOAD_DIR is not owned by the current user")
        yield fd
    finally:
        os.close(fd)


@contextlib.contextmanager
def open_upload(requested: str) -> Iterator[Tuple[int, CheckedUpload]]:
    """Open and verify an upload file; yields (fd, CheckedUpload)."""
    _require_platform_support()
    upload_dir = resolve_media_upload_dir()
    max_bytes = load_max_upload_bytes()
    name = upload_name(requested, upload_dir)
    if forbidden_name(name):
        raise MediaFileError(FORBIDDEN)
    with _upload_dir_fd(upload_dir) as dir_fd:
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
        except FileNotFoundError:
            raise MediaFileError(NOT_FOUND) from None
        except OSError:  # symlink (ELOOP), permission, ...
            raise MediaFileError(NOT_ALLOWED) from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise MediaFileError(NOT_ALLOWED)
            if st.st_size > max_bytes:
                raise MediaFileError(TOO_LARGE)
            if forbidden_content(os.pread(fd, 4096, 0)):
                raise MediaFileError(FORBIDDEN)
            yield fd, CheckedUpload(name=name, path=os.path.join(upload_dir, name), size=st.st_size)
        finally:
            os.close(fd)


def check_upload(requested: str) -> str:
    """Validate a file for sending and return the path to pass to the bridge."""
    with open_upload(requested) as (_, checked):
        return checked.path


@contextlib.contextmanager
def voice_message_file(requested: str) -> Iterator[str]:
    """Yield a path of an Ogg Opus file in the upload directory for sending.

    .ogg files are used as they are. Other audio is converted by ffmpeg, which
    reads the already opened and verified descriptor via stdin. The result is
    written to a new 0600 file in the upload directory (created exclusively,
    without following symlinks) and removed afterwards, also on errors.
    """
    with open_upload(requested) as (in_fd, checked):
        if checked.name.lower().endswith(".ogg"):
            yield checked.path
            return
        upload_dir = os.path.dirname(checked.path)
        max_bytes = load_max_upload_bytes()
        with _upload_dir_fd(upload_dir) as dir_fd:
            temp_name = TEMP_AUDIO_PREFIX + secrets.token_hex(16) + ".ogg"
            out_fd = os.open(
                temp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd
            )
            try:
                try:
                    audio.convert_fd_to_opus_ogg(in_fd, out_fd, max_bytes, AUDIO_CONVERSION_TIMEOUT_SECONDS)
                finally:
                    os.close(out_fd)
                yield os.path.join(upload_dir, temp_name)
            finally:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(temp_name, dir_fd=dir_fd)
