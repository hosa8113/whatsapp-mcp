#!/usr/bin/env python3
"""Token uniqueness check of the deployment wrapper (Python standard library only).

Reads the TOKEN_FILE of every account and compares the effective bridge tokens
in memory. The result is only a verdict: one status word per file and the index
pairs of files with the same effective token. Neither tokens nor digests leave
this process: they are never printed, logged, written to a file or passed as
arguments.

  token_check.py helper <uid> <uid> -- <path>...

The helper mode is run by preflight.py, under "podman unshare" with RUNTIME=podman
(inside the user namespace the operator appears as UID 0 and the container user
as UID 10001; both may own a token file, before and after init-account). With
RUNTIME=docker preflight.py calls compare() in its own process.

Effective token = exactly what the bridge (token_file.go readTokenFile +
config.go validateToken) and the MCP server (config.py read_token_file +
validate_token) use: the file content as ASCII with exactly one trailing LF
removed; nothing else is changed (no case folding, no other whitespace). A
content the bridge would refuse is reported as "invalid", never compared as a
valid token.
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import os
import re
import stat
import sys
from typing import Iterable, List, Optional, Sequence, Tuple

MAX_TOKEN_FILE_BYTES = 1024
MAX_FILES = 256
MIN_TOKEN_LENGTH = 32
MIN_TOKEN_DISTINCT_CHARS = 8
TOKEN_RE = re.compile(r"[A-Za-z0-9\-._~+/]+=*")
TOKEN_MARKERS = ("changeme", "change_me", "change-me", "replaceme", "replace_me", "replace-me",
                 "example", "placeholder", "your_token", "your-token", "yourtoken")

# status word -> fixed reason (no path, no content)
STATUSES = {
    "ok": "valid token",
    "missing": "does not exist",
    "path": "a path component is a symlink or not a directory",
    "symlink": "is a symlink",
    "not_regular": "is not a regular file",
    "links": "has additional hard links",
    "size": f"is larger than {MAX_TOKEN_FILE_BYTES} bytes",
    "owner": "is not owned by the operator or by container UID 10001",
    "mode": "is accessible to group or others",
    "replaced": "was replaced while it was read",
    "unreadable": "cannot be read",
    "invalid": "does not contain a valid token",
}

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def token_problem(token: str) -> Optional[str]:
    """The bridge's token rules (config.go validateToken); never contains the token."""
    if len(token) < MIN_TOKEN_LENGTH:
        return f"token must be at least {MIN_TOKEN_LENGTH} characters (openssl rand -hex 32)"
    if not TOKEN_RE.fullmatch(token):
        return "token contains invalid characters"
    if any(marker in token.lower() for marker in TOKEN_MARKERS):
        return "token looks like a placeholder"
    if len(set(token)) < MIN_TOKEN_DISTINCT_CHARS:
        return "token has too little variety"
    return None


def effective_token(data: bytes) -> Optional[bytes]:
    """The token as the bridge and the MCP server use it; None if they would refuse it."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return None
    if text.endswith("\n"):
        text = text[:-1]
    if token_problem(text) is not None:
        return None
    return text.encode("ascii")


def _meta_status(st: os.stat_result, owners: Iterable[int]) -> Optional[str]:
    if stat.S_ISLNK(st.st_mode):
        return "symlink"
    if not stat.S_ISREG(st.st_mode):
        return "not_regular"
    if st.st_nlink != 1:
        return "links"
    if st.st_size > MAX_TOKEN_FILE_BYTES:
        return "size"
    if st.st_uid not in owners:
        return "owner"
    if stat.S_IMODE(st.st_mode) & 0o077:
        return "mode"
    return None


def read_token(path: str, owners: Iterable[int]) -> Tuple[str, Optional[bytes]]:
    """(status, effective token or None). Every path component is opened without
    following symlinks; the file is checked with lstat before opening (FIFOs and
    devices are never opened) and again on the open descriptor, which must be the
    same file (a swap between check and open is detected)."""
    owners = frozenset(owners)
    if not os.path.isabs(path) or os.path.normpath(path) != path or path == "/" or "\0" in path:
        return "path", None
    parts = path.strip("/").split("/")
    try:
        dfd = os.open("/", _DIR_FLAGS)
    except OSError:
        return "unreadable", None
    try:
        for part in parts[:-1]:
            try:
                nfd = os.open(part, _DIR_FLAGS, dir_fd=dfd)
            except FileNotFoundError:
                return "missing", None
            except OSError as exc:
                return ("path" if exc.errno in (errno.ELOOP, errno.ENOTDIR) else "unreadable"), None
            os.close(dfd)
            dfd = nfd
        name = parts[-1]
        try:
            before = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            return "missing", None
        except OSError:
            return "unreadable", None
        status = _meta_status(before, owners)
        if status:
            return status, None
        try:
            fd = os.open(name, _FILE_FLAGS, dir_fd=dfd)
        except FileNotFoundError:
            return "replaced", None
        except OSError as exc:
            return ("symlink" if exc.errno == errno.ELOOP else "unreadable"), None
        try:
            opened = os.fstat(fd)
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                return "replaced", None
            status = _meta_status(opened, owners)
            if status:
                return status, None
            data = b""
            while len(data) <= MAX_TOKEN_FILE_BYTES:
                chunk = os.read(fd, MAX_TOKEN_FILE_BYTES + 1 - len(data))
                if not chunk:
                    break
                data += chunk
        except OSError:
            return "unreadable", None
        finally:
            os.close(fd)
    finally:
        os.close(dfd)
    if len(data) > MAX_TOKEN_FILE_BYTES:
        return "size", None
    token = effective_token(data)
    del data
    return ("ok", token) if token is not None else ("invalid", None)


def compare(paths: Sequence[str], owners: Iterable[int]) -> Tuple[List[str], List[Tuple[int, int]]]:
    """Statuses in the order of paths and the index pairs (i < j) with the same
    effective token. Compared as HMAC-SHA256 digests under a random key of this
    call (constant-time comparison); key and digests exist only in memory."""
    owners = frozenset(owners)
    key = os.urandom(32)
    statuses: List[str] = []
    digests: List[Optional[bytes]] = []
    for path in paths:
        status, token = read_token(path, owners)
        statuses.append(status)
        digests.append(hmac.new(key, token, hashlib.sha256).digest() if token is not None else None)
        del token
    pairs = [(i, j) for i in range(len(paths)) for j in range(i + 1, len(paths))
             if digests[i] is not None and digests[j] is not None and hmac.compare_digest(digests[i], digests[j])]
    del key, digests
    return statuses, pairs


def format_verdict(statuses: Sequence[str], pairs: Sequence[Tuple[int, int]]) -> str:
    return "".join(f"S {s}\n" for s in statuses) + "".join(f"D {i} {j}\n" for i, j in pairs) + "end\n"


def parse_verdict(text: str, count: int) -> Tuple[List[str], List[Tuple[int, int]]]:
    """Strict parser of the helper's answer; ValueError on anything unexpected."""
    lines = text.split("\n")
    if len(lines) < count + 2 or lines[-1] != "" or lines[-2] != "end":
        raise ValueError("unexpected verdict")
    statuses = []
    for line in lines[:count]:
        word = line[2:]
        if not line.startswith("S ") or word not in STATUSES:
            raise ValueError("unexpected status")
        statuses.append(word)
    pairs = []
    for line in lines[count:-2]:
        m = re.fullmatch(r"D (0|[1-9][0-9]{0,2}) (0|[1-9][0-9]{0,2})", line)
        if not m:
            raise ValueError("unexpected pair")
        i, j = int(m.group(1)), int(m.group(2))
        if not i < j < count or statuses[i] != "ok" or statuses[j] != "ok" or (i, j) in pairs:
            raise ValueError("unexpected pair")
        pairs.append((i, j))
    return statuses, pairs


def helper_main(argv: Sequence[str]) -> int:
    """helper <uid> <uid> -- <path>...: prints only the verdict; exit 2 on bad arguments."""
    if len(argv) < 4 or argv[2] != "--" or not all(a.isdigit() for a in argv[:2]):
        return 2
    paths = list(argv[3:])
    if len(paths) > MAX_FILES:
        return 2
    os.umask(0o077)
    statuses, pairs = compare(paths, (int(argv[0]), int(argv[1])))
    sys.stdout.write(format_verdict(statuses, pairs))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "helper":
        try:
            sys.exit(helper_main(sys.argv[2:]))
        except Exception:  # no traceback on stderr; preflight.py denies on any failure
            sys.exit(3)
    sys.exit(2)
