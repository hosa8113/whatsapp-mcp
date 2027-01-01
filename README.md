# WhatsApp MCP Server

> **About this project:** This is an actively maintained fork of [lharries/whatsapp-mcp](https://github.com/lharries/whatsapp-mcp), which appears to be no longer maintained. Full credit for the original design and implementation goes to [Luke Harries](https://github.com/lharries). This fork keeps the bridge working against current WhatsApp servers (the original fails with `Client outdated (405)` errors) and will receive new features and improvements over time — see [Changes from the original](#changes-from-the-original) and [Roadmap](#roadmap).

This is a Model Context Protocol (MCP) server for WhatsApp.

With this you can search and read your personal Whatsapp messages (including images, videos, documents, and audio messages), search your contacts and send messages to either individuals or groups. You can also send media files including images, videos, documents, and audio messages.

It connects to your **personal WhatsApp account** directly via the Whatsapp web multidevice API (using the [whatsmeow](https://github.com/tulir/whatsmeow) library). All your messages are stored locally in a SQLite database and only sent to an LLM (such as Claude) when the agent accesses them through tools (which you control).

Here's an example of what you can do when it's connected to Claude.

![WhatsApp MCP](./example-use.png)

## Changes from the original

- **Fixed `Client outdated (405) connect failure`** — WhatsApp servers reject stale client versions after a few months. The [whatsmeow](https://github.com/tulir/whatsmeow) dependency is kept up to date (currently the 2026-10-06 snapshot, vendored in `whatsmeow-patched/`) so the bridge can connect.
- **Updated to the current whatsmeow `context.Context` API** — the bridge code was adapted to the breaking API changes introduced upstream, so it builds cleanly against recent whatsmeow versions.
- **Dependency refresh** — transitive dependencies (`libsignal`, `go.mau.fi/util`, `golang.org/x/*`, `go-sqlite3`, etc.) updated alongside whatsmeow.
- **Deny-by-default chat storage** — nothing is stored unless `WHATSAPP_CHAT_SYNC_MODE` is set to `allowlist` or `all`; the same policy also filters every read tool. See [Chat storage policy](#chat-storage-policy).
- **Deny-by-default sending** — the bridge sends nothing unless `WHATSAPP_SEND_MODE` is `allowlist` (only to listed recipients) or `all`. The check runs in the bridge for every client. See [Send policy](#send-policy).
- **MCP tool groups** — no tools are offered unless enabled via `WHATSAPP_MCP_TOOL_GROUPS`.
- **Readiness, health check and container preparation** — `bridge_ready` only after WhatsApp confirmed the login, authenticated `GET /api/health`, a built-in `whatsapp-client healthcheck` command, token files (`WHATSAPP_BRIDGE_TOKEN_FILE`) and an optional separate message directory (`WHATSAPP_MESSAGES_DIR`). See [Health and readiness](#health-and-readiness).
- **`wait_for_message` tool** — block until a new message matching given filters arrives (chat, sender, regex on content), with a timeout. Built for E2E test flows: send a message, then assert on the reply.

> **Maintenance note:** WhatsApp expires old client versions roughly every 3–4 months. If you ever see the 405 error again, update whatsmeow and rebuild:
>
> ```bash
> cd whatsapp-bridge
> go get -u go.mau.fi/whatsmeow@latest && go mod tidy
> ```

## Roadmap

This fork will receive improvements over time. Planned and candidate items are tracked in [Issues](https://github.com/quauhtlimtz/whatsapp-mcp/issues). Contributions and suggestions are welcome.

### Container architecture (planned, decided)

Docker support: the images exist (see [Container images](#container-images)); the Compose deployment is implemented and tested with rootless Podman and synthetic accounts, without a WhatsApp connection; Docker Engine is untested (see [Compose deployment](#compose-deployment)). These decisions are binding:

| # | Decision |
|---|---|
| E1 | **Separate networks per account:** a private internal backend network (bridge + MCP server) and an egress network for the bridge only. The MCP server has no direct Internet access, no bridge port is published, no shared network namespace. |
| E2 | **Podman (rootless) for local development, Docker Engine with a current Docker Compose in production** (locally verified client: Compose v5.8.1, the successor of v2), with one Compose-spec configuration and no runtime-specific special cases where avoidable. |
| E3 | **ffmpeg in the MCP server image** (full audio support), one image variant. |
| E4 | **Local development under the developer's user; production under a dedicated service user.** The production AI agent gets no access to the Docker daemon and is not in the `docker` group. |
| E5 | **New pairing in the container** for the first container test (stage 07.5, separately approved); the existing local session is neither migrated, deleted nor logged out. |
| E6 | **Bind mount of a dedicated upload directory per account**; no mounts of the home directory or the repository; all file checks stay in place. |
| E7 | **linux/amd64 now, arm64 with CI/CD** (stage 11); no QEMU/binfmt locally. |

Compose client: locally verified is **Docker Compose v5.8.1**, the successor of the v2 line (v2.40.3 is the last v2 release), installed user-locally in a versioned directory outside `PATH` and used against the rootless Podman API socket; the `docker` wrapper and the system's `docker-compose` v1 stay unchanged. Production uses a current Docker Compose release. Compose files use no `build:` (v5 builds through Bake/buildx); images come from `deploy/build-images.sh`.

Limits that remain: as long as the agent runs as the same OS user as the containers or the bridge (local development), it can read the token, the configuration and the session; container isolation does not change that. Access to the Docker daemon, the `docker` group or the rootless Podman user is equivalent to full access to all accounts. Plain HTTP from the MCP server to the bridge over the internal backend network is an explicit opt-in for exactly one IPv4 endpoint ([`WHATSAPP_BRIDGE_INTERNAL_HTTP`](#internal-http-between-containers)); `WHATSAPP_SEND_MODE=all` still needs a loopback bind. Not implemented yet: MCP over Streamable HTTP (stage 08).

### Backup, restore, update and recovery (stage 07.7; backup, restore, update and rollback implemented)

Designed in stage 07.7a; the decisions below are binding for the coming sub-stages. **Implemented: the encrypted offline backup** (07.7b, [Backup](#backup)) and **restore into isolated staging volumes, session registry, session marker, conservative generation, duplicate protection, explicit retirement and activation into quarantine** (07.7c, [Session registry](#session-registry), [Restore](#restore)) and **the bridge-side schema guard, the bridge's own start counter, the explicit update and the manual software rollback with mandatory backup and log export** (07.7d, [Schema guard and start counter](#schema-guard-and-start-counter), [Update and rollback](#update-and-rollback)) — synthetic acceptance only; real sessions and keys, and the explicit migration of the already paired accounts, follow in 07.7f; Docker Engine in 07.8. **Not implemented:** releasing a quarantined session, a database migration stage, scheduling and retention.

| Topic | Decision |
|---|---|
| Encryption | **age** only (public-key encryption to an X25519 recipient); no GPG fallback, no own cryptography. Locally available: `age`/`age-keygen` 1.1.1. |
| Authenticity | Ed25519 SSH signature (`ssh-keygen -Y sign`) over the encrypted backup; trusted signer keys (`allowed_signers`) are kept independently of the backups. An integrity hash alone does not prove the origin of a backup. |
| Keys | The backup host holds only the public recipient key and its own signing key; the private restore key is kept separately and offline. |
| Consistency | Offline backups only: bridge and every MCP process of the account stopped, account lock held, session lock held during the capture, no SQLite journal/WAL/SHM files, integrity checked. |
| Scope | Session, `messages.db`, account configuration and a versioned manifest (inside the encrypted archive). Not included: the bridge token (a new unique token is created on disaster recovery), upload directories. Downloads optional, off by default. No compression. |
| Storage | Local private backup directory; one backup = one directory with `backup.tar.age` and `backup.tar.age.sig`, built as a private staging directory and published atomically without overwriting; an incomplete backup is never shown as restorable; nothing is deleted automatically. External copies of complete encrypted backups are made separately; no direct publication on network shares (CIFS). |
| Restore | Only through isolated staging resources, validated without a WhatsApp connection (`--network none`); never into existing volumes with content; no automatic activation, migration or start. The account assignment, format version and completeness are confirmed only after decryption and manifest validation (the file name is not trusted). |
| Duplicate sessions | Session marker, persistent session registry and a transient identity comparison prevent two copies of the same WhatsApp session from being released for connection within the managed environment. |
| Updates | Explicit update operation with a mandatory backup (implemented 07.7d); `start-bridge` never replaces a container. Software rollback and session restore are separate operations; older WhatsApp session data is never restored automatically. |
| Automation | Scheduled backups only after the controlled acceptance (07.7f). |

Binding security requirements for the implementation (S1–S11). Status after stage 07.7d (synthetic acceptance only; real sessions 07.7f, Docker 07.8):

| Requirement | Status |
|---|---|
| S1 session generation | **partial, improved in 07.7d:** registry counter per instance, raised before every `start-bridge`/`pair`, on every observed or unreadable change of the bridge container **and on every change of the bridge's own start counter** `session.generation` in the session volume, which every 07.7d bridge raises under the session lock before any database is opened for writing (so direct engine starts, restarts after a crash or reboot and bridges run directly on the volume are seen, also when this engine never saw a container); an update and a rollback count like a start; an unreadable or unsafe counter is `UNKNOWN` and refuses; restores are `OUTDATED` or `UNKNOWN`, never current. Not seen: bridges built before 07.7d, copies of the volume used elsewhere and then copied back, privileged host processes; no cryptographic session state |
| S2 persistent session registry | **implemented:** private file in the configuration directory, host-wide lock, atomic replacement with `fsync` and revision check, strict validation, fail closed, never recreated; interrupted temporary files are reported, not removed |
| S3 atomic publication | implemented (07.7b, unchanged) |
| S4 restore plan and manifest | **implemented:** `restore --plan` without key (structure, sizes, signature only); manifest formats 1 and 2 validated strictly only after decryption; names not trusted |
| S5 no unintended migration | **implemented (07.7d) for every write path of the bridge:** a read-only schema guard runs at every start under the session lock before any database file is created, opened for writing or migrated, and before WhatsApp is contacted; only a fresh installation and the exact schemas this bridge writes (versioned rule `testdata/schema_compat.json`: whatsmeow 16/8 with exact tables, `messages.db` fingerprint) pass; older (would be migrated), newer, unknown, corrupt and incomplete databases and a registered session without database are refused; no override switch. Restores stage other schemas as `unsupported`; updates and rollbacks compare the schema labels of the images. Residual risk: check and open are separate steps (the files are re-checked by identity right before the writing open, under the same lock; a process of the same user that ignores the lock can still swap them) |
| S6 duplicate sessions | **implemented within this configuration directory and engine:** explicit registration (marker migration) of existing sessions, no automatic markers, lineage-based refusal until the original is retired, unregistered source sessions refuse, optional identity comparison (`UNTESTED` ≠ `DIFFERENT`), activations serialised by locks. Not covered: other hosts, other configuration directories, direct engine commands |
| S7 quarantine | **implemented:** activation only with the quarantine configuration; quarantined instances are refused by `start-bridge`, `pair` and `run-mcp` independently of the account file. Releasing them is not implemented (re-pairing is the safe path) |
| S8 backup currency | **implemented:** `UNVERIFIED` in every manifest (unchanged); a backup counts as mandatory backup for an update only through its local proof (07.7d), and only while the registry generation and the bridge's start counter are unchanged since the backup; `UNKNOWN`, unregistered and pre-07.7d backups never count |
| S9 consistency | implemented (07.7b); the reader also checks the marker and the start counter (07.7d; neither is archived) |
| S10 signatures and trust | **implemented:** creation (07.7b) and verification before decryption over the exact bytes that are decrypted, trusted signers only from the target account file, fixed namespace; key rotation by several signer lines. Not accepted yet: restore on another host with real keys (07.7f) |
| S11 no plaintext intermediates | **implemented** for backup and restore: no plaintext archive on disk, in temporary files or logs — the archive stream exists only in pipes; the restored databases are necessarily plaintext, like the live ones, but only in the private staging/target volumes; unnamed ciphertext copy; workers with log driver `none`, no TTY, verified before start |

The requirements:

- **S1 Session generation:** a backup that may be outdated is never classified as current; automatic engine restarts, direct starts, crashes and unknown states are taken into account conservatively; missing or contradictory generations mean UNKNOWN or refusal. A generation is no proof of cryptographic session consistency.
- **S2 Persistent session registry:** survives host restarts (persistent private state directory, not only a runtime directory), atomic updates with `fsync` and private permissions, safe handling of interrupted updates; missing, damaged or contradictory entries are refused, lost identity assignments are never recreated automatically.
- **S3 Atomic backup publication:** backup and signature form one unit; the complete backup directory is published atomically and without overwriting only after encryption, signature, all process exit codes and `fsync` succeeded; staging leftovers are never deleted automatically.
- **S4 Restore plan:** without decryption only the outer structure, size and signature can be checked.
- **S5 No unintended database migration:** schema compatibility is checked again immediately before a possible migration (with a guard inside the bridge before the automatic whatsmeow migration to be evaluated); unknown or unsupported schema states are refused; `start-bridge` must not migrate unintentionally.
- **S6 Duplicate-session protection:** existing paired sessions are adopted explicitly; missing markers of existing or restored sessions are never recreated automatically; restored copies keep the original instance assignment; concurrent activations are serialised; unclear states are refused; an active original and a restored copy are never released for connection at the same time. Limits: other hosts, other configuration directories and direct engine commands are not covered.
- **S7 Quarantine after a session restore:** a restored session stays in a persistent quarantine (`SEND_MODE=none`, `CHAT_SYNC_MODE=none`, no MCP tools, no automatic connection) that a change of the account configuration alone cannot lift; activation and, later, sending need separate approvals. When in doubt about a session's validity, a new manual pairing is preferred.
- **S8 Backup currency:** as long as S1, S2 and S6 are not implemented, no backup counts as demonstrably current: the manifest states its currency/generation explicitly as `UNKNOWN`/`UNVERIFIED` (never a made-up generation or a default that suggests currency), and such a backup is not accepted as the mandatory backup before an update.
- **S9 Consistency of all components:** the session lock is held for the whole creation of the plaintext archive stream; the relevant MCP processes must have ended; `messages.db`, the account configuration and optional downloads are checked for consistency and changes as well; unknown or changed states abort without publication; the archived bytes must match the hashes in the manifest.
- **S10 Signatures and trust:** signatures are verified only against independently managed trusted public keys, with the fixed SSH signature namespace `whatsapp-mcp-backup`; a public key contained in a backup is never adopted; a valid signature proves neither currency nor correctness of a session, and a compromised backup host can still sign backups; key rotation and restores on another host are part of the design.
- **S11 No unencrypted intermediate products:** no plaintext tar archive on disk, no plaintext in temporary files or container logs; the backup reader container runs with logging driver `none` (verified before it starts) and without a TTY; its stdout carries only the archive stream, stderr only sanitised status; the archive stream is never shown in a terminal or agent session; every pipeline exit code is checked and any error means no publication; incomplete encrypted staging artefacts are never deleted automatically. A restore writes the databases themselves in plaintext (as the bridge needs them) — only into the private staging volumes, never as an archive or temporary file.

**Identity audits (stage 07.7a.1):** acceptance tests compare WhatsApp identities only through private audit tooling outside the repository. A salted hash of a low-entropy value (phone number / JID user part, LID user part) is *pseudonymous*, not anonymous: whoever has the salt can recover the value by trying all candidates. Such fingerprints are therefore never persisted; they are compared only within one run under a random in-memory HMAC-SHA256 key per run (one domain per feature, `compare_digest`), and only the verdict (equal / different / UNTESTED) is kept. Only high-entropy fingerprints (device identity, account signature key) may be kept, solely for recovery acceptance, and they are still treated as confidential pseudonymous audit data; audit values are never printed. Finding D1 (07.6b audit file with persisted low-entropy fingerprints) was remediated by removing those fields; a logical removal does not guarantee physical erasure on SSDs, copy-on-write file systems, snapshots or external copies.

### Draft management and scheduled messaging (stage 15, optional, not implemented)

A possible later extension, recorded in the roadmap only; containerisation has priority:

- Tools `create_draft`, `list_drafts`, `get_draft`, `update_draft`, `delete_draft`, `send_draft`, possibly as their own tool group `draft`.
- A separate persistent draft database per account.
- Drafts can be created and edited without a current send permission; creating or editing a draft never sends anything.
- The bridge's server-side recipient allowlist decides when a draft is actually sent.
- Optional scheduled sending, configurable time zone (default `Europe/Zurich`).
- Protection against double sending, no uncontrolled retries; an unknown send outcome is reported as `unknown`.
- Drafts are not synchronised with drafts in the native WhatsApp apps.

> *Caution:* as with many MCP servers, the WhatsApp MCP is subject to [the lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/). This means that project injection could lead to private data exfiltration.

## Installation

### Prerequisites

- Go **1.26.11 or newer** (1.26.2 has known standard library vulnerabilities in TLS, `net/http` and `os.Root`) and a C compiler (CGO, for SQLite)
- Python 3.11+
- Anthropic Claude Desktop app (or Cursor)
- UV (Python package manager), install with `curl -LsSf https://astral.sh/uv/install.sh | sh`
- FFmpeg (_optional_) - Only needed for audio messages. If you want to send audio files as playable WhatsApp voice messages, they must be in `.ogg` Opus format. With FFmpeg installed, the MCP server will automatically convert non-Opus audio files. Without FFmpeg, you can still send raw audio files using the `send_file` tool.

### Steps

1. **Clone this repository**

   ```bash
   git clone https://github.com/quauhtlimtz/whatsapp-mcp.git
   cd whatsapp-mcp
   ```

2. **Run the WhatsApp bridge**

   The bridge refuses to start without an API token (see [Configuration](#configuration)). Generate one, then navigate to the whatsapp-bridge directory and run the Go application:

   ```bash
   export WHATSAPP_BRIDGE_TOKEN="$(openssl rand -hex 32)"
   cd whatsapp-bridge
   go run .
   ```

   By default the bridge stores no messages (`WHATSAPP_CHAT_SYNC_MODE=none`); see [Chat storage policy](#chat-storage-policy) to opt in.

   The first time you run it, you will be prompted to scan a QR code. Scan the QR code with your WhatsApp mobile app to authenticate. The QR code is only shown in an interactive terminal; afterwards the bridge can run without one (see [Pairing and headless operation](#pairing-and-headless-operation)).

   After approximately 20 days, you will might need to re-authenticate.

3. **Connect to the MCP server**

   Copy the below json with the appropriate {{PATH}} values:

   ```json
   {
     "mcpServers": {
       "whatsapp": {
         "command": "{{PATH_TO_UV}}", // Run `which uv` and place the output here
         "args": [
           "--directory",
           "{{PATH_TO_SRC}}/whatsapp-mcp/whatsapp-mcp-server", // cd into the repo, run `pwd` and enter the output here + "/whatsapp-mcp-server"
           "run",
           "main.py"
         ],
         "env": {
           "WHATSAPP_BRIDGE_TOKEN": "{{SAME_TOKEN_AS_THE_BRIDGE}}",
           "WHATSAPP_MCP_TOOL_GROUPS": "read",
           "WHATSAPP_CHAT_SYNC_MODE": "{{SAME_AS_THE_BRIDGE}}",
           "WHATSAPP_CHAT_ALLOWLIST": "{{SAME_AS_THE_BRIDGE}}"
         }
       }
     }
   }
   ```

   The config file now contains a secret: keep it private and out of version control. `WHATSAPP_MCP_TOOL_GROUPS` is opt-in; without it no tools are offered (see [MCP Tools](#mcp-tools)).

   For **Claude**, save this as `claude_desktop_config.json` in your Claude Desktop configuration directory at:

   ```
   ~/Library/Application Support/Claude/claude_desktop_config.json
   ```

   For **Cursor**, save this as `mcp.json` in your Cursor configuration directory at:

   ```
   ~/.cursor/mcp.json
   ```

4. **Restart Claude Desktop / Cursor**

   Open Claude Desktop and you should now see WhatsApp as an available integration.

   Or restart Cursor.

### Configuration

Both components are configured through environment variables. [`.env.example`](.env.example) documents all of them; it is a template only and is **not** loaded automatically.

| Variable | Used by | Required | Default | Meaning |
|---|---|---|---|---|
| `WHATSAPP_BRIDGE_TOKEN` | bridge + MCP server | yes (or `_FILE`) | – | Bearer token for the bridge REST API. Min. 32 characters (`A-Z a-z 0-9 - . _ ~ + /`). Placeholder values are rejected. |
| `WHATSAPP_BRIDGE_TOKEN_FILE` | bridge + MCP server | alternative | – | Absolute path of a file with the token (e.g. a Docker/Podman secret). Exactly one of `WHATSAPP_BRIDGE_TOKEN` and `WHATSAPP_BRIDGE_TOKEN_FILE` may be set. See [Token file](#token-file). |
| `WHATSAPP_BRIDGE_HOST` | bridge | no | `127.0.0.1` | Bind address of the REST API. A non-loopback address must be set explicitly. |
| `WHATSAPP_BRIDGE_PORT` | bridge | no | `8080` | Port of the REST API (1–65535). |
| `WHATSAPP_BRIDGE_URL` | MCP server | no | `http://127.0.0.1:8080` | Bridge base URL without path, query, fragment or credentials. Plain `http` only for loopback hosts, or exactly `http://<WHATSAPP_BRIDGE_INTERNAL_HTTP>`. |
| `WHATSAPP_BRIDGE_INTERNAL_HTTP` | MCP server | no | empty (off) | Exactly one `A.B.C.D:PORT` in 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16 that may be reached over plain `http` (container backend network). See [Internal HTTP between containers](#internal-http-between-containers). |
| `WHATSAPP_MESSAGES_DB` | MCP server | no | `whatsapp-bridge/store/messages.db` | Message database (opened read-only); relative paths are resolved against the repository root. With `WHATSAPP_MESSAGES_DIR`: `<that directory>/messages.db`. |
| `WHATSAPP_CHAT_SYNC_MODE` | bridge + MCP server | no | `none` | `none`, `allowlist` or `all`. See [Chat storage policy](#chat-storage-policy). |
| `WHATSAPP_CHAT_ALLOWLIST` | bridge + MCP server | no | empty | Comma-separated full chat JIDs for `allowlist` mode. Must be empty with `all`. |
| `WHATSAPP_BRIDGE_ALLOW_MONITOR_WRITE` | bridge + MCP server | no | `false` | `true` allows POST/DELETE on `/api/monitor` (within the static allowlist only). |
| `WHATSAPP_SEND_MODE` | bridge | no | `none` | `none`, `allowlist` or `all`. See [Send policy](#send-policy). `all` only with a loopback `WHATSAPP_BRIDGE_HOST`. |
| `WHATSAPP_SEND_ALLOWLIST` | bridge | no | empty | Comma-separated recipients for `allowlist` mode. Must be empty in the other modes. |
| `WHATSAPP_MCP_TOOL_GROUPS` | MCP server | no | empty (no tools) | Comma-separated: `read`, `send`, `media`, `admin`. |
| `WHATSAPP_STORE_DIR` | bridge | no | `store` | Session (`whatsapp.db`); also the message database (`messages.db`) unless `WHATSAPP_MESSAGES_DIR` is set. |
| `WHATSAPP_MESSAGES_DIR` | bridge | no | empty (= `WHATSAPP_STORE_DIR`) | Separate directory for `messages.db`. See [Separate message directory](#separate-message-directory). |
| `WHATSAPP_MEDIA_DOWNLOAD_DIR` | bridge | no | `media/downloads` | Media downloaded from WhatsApp. |
| `WHATSAPP_MEDIA_UPLOAD_DIR` | bridge + MCP server | no | `media/uploads` (bridge) / `whatsapp-bridge/media/uploads` (MCP server) | The only directory files may be sent from. |
| `WHATSAPP_BRIDGE_MAX_REQUEST_BYTES` | bridge | no | `524288` (512 KiB) | Max. REST request body (1 KiB – 16 MiB). |
| `WHATSAPP_MEDIA_MAX_UPLOAD_BYTES` | bridge + MCP server | no | `67108864` (64 MiB) | Max. size of a file to send (1 B – 1 GiB). |
| `WHATSAPP_MEDIA_MAX_DOWNLOAD_BYTES` | bridge | no | `67108864` (64 MiB) | Max. size of a downloaded media file (1 B – 1 GiB). |
| `WHATSAPP_MEDIA_MAX_CONCURRENT` | bridge | no | `2` | Parallel media uploads/downloads (1–16); more requests get `503`. |
| `WHATSAPP_LOG_LEVEL` | bridge + MCP server | no | `INFO` | `DEBUG`, `INFO`, `WARN` or `ERROR`. |
| `WHATSAPP_LOG_FORMAT` | bridge + MCP server | no | `text` | `text` or `json` (one object per line). |
| `WHATSAPP_LOG_TIMEZONE` | bridge + MCP server | no | `Europe/Zurich` | IANA time zone of the ISO-8601 timestamps. |
| `WHATSAPP_MAX_OPEN_FILES` | bridge (also `healthcheck`) + MCP server | no | `1024` | `RLIMIT_NOFILE` (soft and hard) each process sets for itself and its child processes at start, integer 256–65536. The hard limit is never raised. The MCP server never raises its soft limit either; the bridge never raises the soft limit it sees in `main`, but a lower soft limit inherited from its parent can end higher (up to the configured value), see the Go note in [File descriptor limit](#file-descriptor-limit). An invalid value or a limit that cannot be set or verified stops the process. Not enforced on Windows. See [File descriptor limit](#file-descriptor-limit). |

The token is required by the bridge and by the MCP server as soon as any tool group is enabled (also `read`, because every data access first verifies the bridge policy). Without tool groups the MCP server starts without a token and offers no tools. Generate it with `openssl rand -hex 32` and use the same value for the bridge and the MCP server. Every REST request must carry it as `Authorization: Bearer <token>`; tokens in URLs, query parameters or request bodies are not accepted. The bridge validates its configuration before it opens the session database and exits with code 2 on errors.

#### Token file

`WHATSAPP_BRIDGE_TOKEN_FILE` keeps the token out of the process environment (which `docker inspect` and `/proc/<pid>/environ` show). Bridge, MCP server and `whatsapp-client healthcheck` read it with the same rules:

- Exactly one source: setting both `WHATSAPP_BRIDGE_TOKEN` and `WHATSAPP_BRIDGE_TOKEN_FILE` is a configuration error (the MCP server rejects it even without tool groups; it reads the file only when a tool group needs the token).
- Absolute path to a **regular file**; the last path component must not be a symlink (directories above it may be); FIFOs, devices, sockets and directories are refused without being opened.
- Owned by the user running the process, **no group/other permissions** (`0600` or `0400`), exactly one hard link, at most 1024 bytes.
- The file is checked with `lstat`, opened with `O_NOFOLLOW|O_NONBLOCK` and checked again on the opened descriptor; both must be the same file, so a replacement between check and open is detected.
- Exactly one trailing newline is removed (as written by `openssl rand -hex 32 > file`); any other whitespace, control or non-ASCII character is rejected by the normal token validation (length, character set, placeholders, variety).
- Errors name the variable, never the token or the path. The token is read once at startup; to rotate it, write a new file and restart bridge and MCP server. No token is ever generated or rotated automatically.

#### Internal HTTP between containers

Without `WHATSAPP_BRIDGE_INTERNAL_HTTP` nothing changes: `https` to any host, plain `http` only to loopback. In a container deployment the MCP server reaches the bridge over the per-account internal backend network, which is not loopback. For that case exactly one endpoint can be released explicitly:

```bash
WHATSAPP_BRIDGE_INTERNAL_HTTP=172.30.10.2:8080   # example only, not a fixed deployment address
WHATSAPP_BRIDGE_URL=http://172.30.10.2:8080      # must be exactly http://<that endpoint>
```

- **One canonical IPv4 address and an explicit port:** four decimal octets without leading zeros (octal, hex, integer and short forms are refused), port 1–65535 without leading zero; no host name (so no DNS lookup), no IPv6, no wildcard, no list, no path, query, fragment or user info, no whitespace or control characters.
- **Only RFC 1918 networks:** 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 — not `ipaddress.is_private`, which also includes loopback, link-local (incl. the metadata address 169.254.169.254), 0.0.0.0/8 and other special ranges. CGNAT (100.64.0.0/10), public addresses and the boundary addresses of the three networks are refused. The network, broadcast and gateway address of the actual container subnet are refused by the deployment preflight ([Compose deployment](#compose-deployment)).
- **Exact coupling:** with the variable set, `WHATSAPP_BRIDGE_URL` must be the identical string `http://<ip>:<port>`; another IP, port, scheme, a trailing slash or a different spelling is a configuration error (exit code 2). Nothing is normalised.
- **Transport:** unchanged rules (`trust_env=False`, no redirects, bearer header, fixed REST paths, size limits, deadlines, no retries). In addition the HTTP session of every request has a single transport adapter, mounted for the configured base URL only, which re-checks scheme, host and port of each prepared request; any other target fails before a connection is made. No tool takes a host, URL or port.
- **Bridge:** no change. It binds to the configured `WHATSAPP_BRIDGE_HOST`; `WHATSAPP_SEND_MODE=all` is still refused for a non-loopback bind.

**This is plain HTTP.** The bearer token and all requests and answers (including message texts and recipients) cross the backend network unencrypted. A private address does **not** authenticate the bridge cryptographically: whoever can take over that address or read that network can read the token and impersonate the bridge. The mode is only acceptable on an isolated per-account internal network with exactly the bridge and its MCP server attached, no published ports and no other containers; it is not meant for LAN or host networks. Container hardening such as `cap_drop: ALL` (no `NET_RAW`) reduces but does not rule out network attacks from a compromised container on the same network. Peer authentication (TLS with certificate pinning or mutual TLS) is an open finding for stages 09/10.

Container runtimes: a Compose file secret (without Swarm) is a read-only bind mount that keeps the owner and mode of the host file (measured with rootless Podman; *expected* with Docker), so the host file must belong to the container's UID 10001 with mode `0400`/`0600`. Secret `uid`/`gid`/`mode` options are ignored outside Swarm. Rootless Podman maps the host user to `root` inside the container, so a file owned by the host user appears `root`-owned and is refused; the Compose deployment therefore provisions the host file with `podman unshare` (see [Compose deployment](#compose-deployment)). The rules above are not relaxed for any runtime.

### Runtime directories and file security

Relative bridge paths are resolved against the bridge's working directory (normally `whatsapp-bridge/`); relative MCP-server paths against the repository root. Use **absolute paths** when the two processes do not run from this repository. Set `WHATSAPP_MEDIA_UPLOAD_DIR` to the same directory for both.

```text
whatsapp-bridge/                 (bridge working directory)
├── store/            0700  WHATSAPP_STORE_DIR
│   ├── whatsapp.db   0600  WhatsApp session (keys!) – never share or send
│   ├── messages.db   0600  stored messages (see chat storage policy)
│   └── *-wal/-shm/-journal  0600  created by SQLite
└── media/
    ├── downloads/    0700  WHATSAPP_MEDIA_DOWNLOAD_DIR  downloaded media, 0600 files
    └── uploads/      0700  WHATSAPP_MEDIA_UPLOAD_DIR    files released for sending
```

- **Separation:** the runtime directories (three, or four with `WHATSAPP_MESSAGES_DIR`) must not be equal or nested — checked on the configured paths and again on the real paths after resolving symlinks. They must not be symlinks and must be owned by the current user.
- **Permissions (Linux/macOS):** both processes run with umask `0077`. Missing directories are created with `0700`; database files are created with `0600` before SQLite opens them, so SQLite's WAL/SHM/journal files inherit `0600`. Too open permissions of exactly these directories and database files are tightened (with a warning); nothing else is changed and nothing is changed recursively. Symlinked or hard-linked database files stop the bridge.
- **Sending files:** `send_file`/`send_audio_message` only accept a file name or an absolute path **directly** inside the upload directory (no subdirectories). Both the MCP server and — independently — the bridge open the file relative to the directory (Go `os.Root`, Python `dir_fd` + `O_NOFOLLOW`) and check the *opened* file: regular file, exactly one hard link, size limit, not a symlink (also inside the directory), not a FIFO/device/socket/directory. Files that look like databases, sessions or keys (names like `*.db`, `.env`, `*.key`, `*.pem`, `id_*`; SQLite or private-key content) are refused — a heuristic, not a guarantee: never put secrets into the upload directory.
- **Audio conversion:** ffmpeg reads the already verified file descriptor via stdin (`-protocol_whitelist pipe`, no shell, no file paths) and writes to a new `0600` file in the upload directory that is removed after sending, also on errors. Size (output ≤ upload limit) and run time (120 s) are limited. ffmpeg gets only `PATH` as its environment (no token or other configuration is inherited). ffmpeg must be installed for non-`.ogg` audio.
- **Downloads:** media is streamed to disk and aborted once it exceeds the download limit (the size announced in the message metadata is checked first). File names are generated internally (`<type>-<hash><ext>`); neither the chat JID nor the sender's file name is used as a path. Files are created exclusively with `0600` and never overwrite existing files; downloading the same message again returns the existing file. The original file name is returned as metadata.
- **Request bodies:** every REST body is limited after authentication; `413` if exceeded (also for chunked bodies), `400` for invalid JSON or data after the JSON object.

Limit rationale: request bodies only carry text and paths (WhatsApp allows 65 536 characters; JSON escaping can need 6 bytes per character → 512 KiB). Media is held in memory for upload by whatsmeow, so 64 MiB bounds RAM per request while covering typical WhatsApp media; raise it deliberately for large documents.

**Windows:** Unix mode bits are not an access control there and the bridge only warns about it. Restrict the runtime directories with NTFS ACLs to your account, e.g. `icacls store /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"` (same for `media`). The MCP server refuses media access on platforms without `O_NOFOLLOW`/`dir_fd`. **WSL:** keep the repository on the Linux filesystem (e.g. `~/…`); on Windows drives (`/mnt/c`) permissions are not enforced and the bridge refuses to start.

#### Session lock

The bridge holds an exclusive lock on `session.lock` in `WHATSAPP_STORE_DIR` for its whole lifetime (`flock(LOCK_EX|LOCK_NB)`), taken after the runtime directories are checked and **before** any session or message database is created or opened, and before REST or WhatsApp start. A second bridge on the same session directory — also in another container on the same volume — logs `session_locked` and exits with code 1 without touching any file. The lock file is opened without following symlinks and without blocking, created with `0600` if missing and never deleted; it must be a regular file owned by the current user with mode `0600` and exactly one link (otherwise `session_lock_failed`). The kernel releases the lock when the process ends, also after `SIGKILL`. Pairing and headless operation take the same lock; `whatsapp-client healthcheck` takes none.

Limits: the lock is cooperative (a bridge built before it, or any other program, ignores it — never run such a build on the same session), a replacement of `session.lock` after locking is not detected, it does not protect against privileged host processes or copied sessions, does not work across hosts, and network filesystems are untested. **The bridge runs on Linux only**: on other platforms the lock is not implemented and the bridge refuses to start (`session_lock_failed`, fail closed).

#### Schema guard and start counter

whatsmeow migrates `whatsapp.db` automatically when it opens it, and its version table can be written even before that. Since stage 07.7d the bridge therefore checks both databases **read-only at every start, under the session lock, before any database file is created, opened for writing or migrated and before REST or WhatsApp start** (S5). The files are opened without following symlinks, must be regular private files with one link, and are read through an immutable, query-only SQLite connection on the already opened descriptor; key columns are never read. Possible results (log `session_schema_checked` or `session_schema_refused` with the `session` and `messages` states; exit code 1 on refusal):

| State | Meaning | Start |
|---|---|---|
| `absent` | no database yet (fresh installation, or an unfinished first pairing without `messages.db`) | allowed; the bridge creates the databases |
| `supported` | exactly the schema this bridge writes | allowed |
| `older` | older whatsmeow version (would be migrated) | refused |
| `newer` | newer whatsmeow version | refused |
| `unknown` | other tables or columns, extra or missing version rows, more than one device, another `messages.db` schema | refused |
| `corrupt` | not SQLite, WAL mode, integrity check failed | refused |
| `incomplete` | hot journal, WAL/SHM files, or one database without the other | refused |
| `missing_registered_session` | the volume holds a session marker (`session.instance`) but no session database | refused: a registered session is never initialised again |

The compatibility rule is versioned in `testdata/schema_compat.json` (rule 1: whatsmeow 16 / compat 8 with its exact tables, the `messages.db` fingerprint and `user_version` 0). The Go guard builds the expected whatsmeow schema in memory from the pinned library and is bound to that file by a test, the restore worker by another; both images carry it as the label `ch.klf.whatsapp-mcp.schema-compat` (set by `deploy/build-images.sh`), which the preflight compares with the checkout. There is no switch to disable the guard or accept another schema; a schema change needs an explicit migration stage. Check and open are separate steps: right before the databases are opened for writing (still under the lock) the bridge re-checks that the files are the checked ones (or empty new files); a process of the same user that ignores the session lock can still swap them in between. `whatsapp-client healthcheck` opens no database.

After the guard passed, and before any database is opened for writing, the bridge raises its **start counter** `session.generation` in the store directory (`whatsapp-mcp-session-generation 1 <n>`, `0600`, one link, written to a temporary file, synced, renamed, directory synced; log `session_generation_advanced`). A missing counter counts as 0; an unsafe, unparsable or out-of-range counter, or a leftover temporary file of an interrupted update, stops the bridge (`session_generation_failed`) and is never repaired or removed automatically. A failed start after the counter was raised still counts as a use. The healthcheck never touches it. The counter is not a security boundary (the same user can rewrite it); it lets the deployment see bridge starts it did not initiate (S1). The backup checks it but never archives it.

Start modes: **standalone** (binary or a container started directly) and **managed** (`compose.sh`) run the same guard and counter; a **pairing** start (`pair`, TTY) is a regular start with the same guard (a fresh or unfinished pairing passes); the **regular** headless start additionally needs a registered, active instance in the managed deployment (checked by the wrapper, not the bridge — the bridge has no access to the registry, no host mount and no engine socket); the **healthcheck** neither checks, initialises, migrates nor counts.

#### File descriptor limit

At start, before any file, socket or database is opened, the bridge (and its `healthcheck` subcommand) and the MCP server lower their own `RLIMIT_NOFILE` to `WHATSAPP_MAX_OPEN_FILES`: hard = min(configured, current hard), soft = min(configured, current soft, new hard). Child processes (regex worker, ffmpeg) inherit it. The result is read back and logged (`open_files_limit`, MCP: `open_files` in `mcp_server_starting`); a failure stops the process (`open_files_limit_failed`, MCP: configuration error, exit 2). The MCP server applies it also without any tool group. Note on Go (1.26, Linux): before `main`, the Go runtime raises an inherited soft limit to hard − 1; an inherited soft limit below the configured value is therefore not preserved by the bridge (the result never exceeds the configured value or the inherited hard limit).

Existing installations: the database files stay in `store/` and are not moved. Media previously downloaded to `store/<chat>/…` is not moved or deleted; new downloads go to `media/downloads/`. Files to send must now be copied into the upload directory first.

#### Separate message directory

Without `WHATSAPP_MESSAGES_DIR` nothing changes (legacy layout above: `whatsapp.db` and `messages.db` in `WHATSAPP_STORE_DIR`). With it, the message database gets its own directory, so it can be given to the MCP server (later as a read-only container mount) without the session keys:

```text
/data/session/        0700  WHATSAPP_STORE_DIR       whatsapp.db (+ -wal/-shm/-journal)   bridge only
/data/messages/       0700  WHATSAPP_MESSAGES_DIR    messages.db (+ -journal)             bridge rw, MCP read-only
/data/media/uploads/  0700  WHATSAPP_MEDIA_UPLOAD_DIR                                     bridge + MCP
/data/media/downloads/0700  WHATSAPP_MEDIA_DOWNLOAD_DIR                                   bridge
```

- The messages directory must not be equal to, inside of, or a parent of any other runtime directory (also after resolving symlinks), so a mount of it can never contain the session. Setting it to the store directory is rejected; leave it unset for the legacy layout.
- SQLite keeps its side files next to each database; `messages.db` keeps the rollback journal (`journal_mode=delete`, no WAL), which the MCP server can read through a read-only mount (`mode=ro`, verified with a synthetic database in a `0500` directory).
- **No automatic migration.** The bridge never moves, copies or overwrites a database. If `WHATSAPP_MESSAGES_DIR` is set while a `messages.db` (or its side files) still exists in the store directory, or a `whatsapp.db` exists in the messages directory, the bridge refuses to start before creating any file. To switch an existing installation, stop the bridge, move `messages.db` yourself, set both variables (`WHATSAPP_MESSAGES_DB` for the MCP server) and start again.

### Building the bridge

Build with an explicitly selected, patched toolchain so that an older system Go (or an automatic toolchain switch) is never used by accident:

```bash
cd whatsapp-bridge
GOTOOLCHAIN=local GOFLAGS=-mod=readonly CGO_ENABLED=1 ~/.local/opt/go1.26.11/bin/go build -o whatsapp-client .
go version whatsapp-client   # must print go1.26.11 (or newer)
```

Adjust the path to where Go 1.26.11 or newer is installed. Run `go vet`, `go test` and `govulncheck` with the same toolchain (put its `bin` directory first in `PATH`, because `govulncheck` uses the `go` command found there).

### Container images

Two images are built from the same source state with `deploy/build-images.sh` (context: the repository root, filtered by the allowlist in `.dockerignore`). They are deployed with the [Compose deployment](#compose-deployment); the images are not published.

| Image | Build stage | Runtime base | Contents |
|---|---|---|---|
| `whatsapp-bridge` (`deploy/Dockerfile.bridge`) | `docker.io/library/golang:1.26.11-trixie` (CGO, `-trimpath -buildvcs=false -ldflags "-s -w"`, `go mod verify`) | `gcr.io/distroless/base-debian13:nonroot` | only `/usr/local/bin/whatsapp-client` (needs `libc.so.6` only); no shell, no package manager |
| `whatsapp-mcp-server` (`deploy/Dockerfile.mcp`) | `docker.io/library/python:3.11.18-slim-trixie` + `ghcr.io/astral-sh/uv:0.13.13`, `uv sync --locked --no-dev --no-install-project` | same Python image + Debian `ffmpeg` (`--no-install-recommends`) | `/app/.venv` and the 12 server modules; tests only in the separate `test` target |

All base images are pinned to multi-arch index digests in the Dockerfiles; `--platform` selects `linux/amd64` (arm64 follows with CI, stage 11).

- **Non-root:** both run as `10001:10001` (numeric `USER`). Application files are owned by root and not writable; the bridge image contains no file owned by UID 10001, the MCP image no setuid/setgid program. Both work with a read-only root filesystem: the bridge writes only to the mounted runtime directories, the MCP server only to `/tmp` (Docker: `--tmpfs /tmp`; Podman adds one with `--read-only`).
- **Defaults (deny by default):** bridge `WHATSAPP_STORE_DIR=/data/session`, `WHATSAPP_MESSAGES_DIR=/data/messages`, `WHATSAPP_MEDIA_UPLOAD_DIR=/data/media/uploads`, `WHATSAPP_MEDIA_DOWNLOAD_DIR=/data/media/downloads`, `WHATSAPP_BRIDGE_TOKEN_FILE=/run/secrets/bridge_token`, `WHATSAPP_SEND_MODE=none`, `WHATSAPP_CHAT_SYNC_MODE=none`, loopback bind. MCP server `WHATSAPP_MESSAGES_DB=/data/messages/messages.db`, `WHATSAPP_MEDIA_UPLOAD_DIR=/data/media/uploads`, `WHATSAPP_BRIDGE_TOKEN_FILE=/run/secrets/bridge_token`, no tool groups (without tool groups the token file is not read, so the server starts without token and bridge). To pass the token as a variable instead, also set `WHATSAPP_BRIDGE_TOKEN_FILE=` (empty). No token, allowlist, session or `VOLUME` is part of an image; runtime directories come from the deployment.
- **Health check:** the bridge image declares `HEALTHCHECK CMD ["/usr/local/bin/whatsapp-client","healthcheck"]` (interval 30 s, timeout 5 s, start period 90 s, 3 retries). Podman keeps it only in Docker image format, so the script builds with `--format docker`.
- **MCP over stdio in a container:** start with `-i`. The server ends on stdin EOF, `SIGTERM` and `SIGINT` itself, also as PID 1 (see [MCP server shutdown](#mcp-server-shutdown)); an init process (`--init`, Compose `init: true`) is still required for reaping orphaned processes and signal forwarding. Images built before this change do not contain the lifecycle code. Verified behind `compose run` with rootless Podman (stages 07.4d/07.4e).
- **Runtime directory owners:** the bridge refuses directories and token files not owned by its UID. Under rootless Podman a host file appears as `root` inside the container unless the user namespace maps it (e.g. `--userns keep-id:uid=10001,gid=10001`) or it is owned by the mapped UID (`podman unshare chown 10001:10001 …`). `deploy/init-account.sh` does this for new, empty resources (see [Compose deployment](#compose-deployment)).

Build (no registry login, no push, never `latest`; images are tagged `localhost/…`):

```bash
deploy/build-images.sh --runtime podman            # release build: clean working tree, tag <commit sha12>
deploy/build-images.sh --runtime podman --dev      # development build of uncommitted changes, tag dev-<input hash12>
deploy/build-images.sh --runtime docker --skip-tests
```

The script builds the bridge, runs the Python test suite in the MCP `test` target (tagged `localhost/whatsapp-mcp-server-test:<tag>`; the script never deletes images), builds the MCP image, and fails if the build inputs changed in between. Labels: `org.opencontainers.image.{source,revision,version,created,licenses}` plus `ch.klf.whatsapp-mcp.build-kind` (`release`/`dev`), `ch.klf.whatsapp-mcp.context-sha256` (hash of all build inputs) and `ch.klf.whatsapp-mcp.policy-version` (from `policySemanticsVersion`). Development builds carry `revision=<HEAD>-dirty` and are not meant to be published. Build-specific labels are passed with `--label` because buildah reuses a cached `LABEL` step even when its build-arg values changed. Licences: MIT for the project; the bridge binary also contains whatsmeow (MPL-2.0).

Reproducibility limits: base images and Python/Go dependencies are pinned, release builds use the commit time for timestamps (`--timestamp` / `SOURCE_DATE_EPOCH`), but the Debian packages (`ffmpeg` and its libraries) are installed from the current archive, so images are not bit-for-bit reproducible. The MCP image is large (about 615 MB, ffmpeg and its libraries about 450 MB). Tested with rootless Podman 4.9.3 (buildah 1.33.7); Docker Engine/BuildKit is not tested yet.

### Compose deployment

> **Status (stage 07.4e):** the files below are covered by automated tests (strict parser, preflight logic against synthetic inventories, the wrapper scripts with fake tools, `compose config` with Compose v5.8.1) and were run with **rootless Podman 4.9.3, Compose v5.8.1 and synthetic accounts** (stages 07.4d/07.4e): initialisation, secrets, mounts, limits, network and DNS isolation, health checks, the MCP lifecycle behind `compose run` and the session checks of the wrapper. A synthetic fake bridge stood in for the bridge; the real bridge ran only behind `--network none`. Stage 07.4g added the [upload import](#upload-import) (measured with Podman and development images). Stage 07.4h (*release image acceptance*) builds clean release images from a committed revision and repeats the isolated bridge, MCP, deployment, isolation and import tests with them, without any WhatsApp connection. Stage 07.5 paired a dedicated test account in the container (the user scanned the QR code) and ran it headless with real WhatsApp readiness, restarts without re-pairing and a stable device identity; it found that every `start-bridge` recreated the container (F1), fixed in stage 07.5d (see *Bridge start* below). **Untested:** Docker Engine (stage 07.8). Statements below say whether they were *measured* (Podman) or are *expected* (Docker).

| File | Purpose |
|---|---|
| `deploy/compose.yaml` | services `bridge`, `mcp` (profile `mcp`), `bridge-pair` (profile `pairing`); networks, external volumes, token secret |
| `deploy/compose.secret-bind.yaml` | alternative token mount (read-only bind mount instead of a Compose secret) |
| `deploy/compose.sh <account> <operation>` | the only supported way to run Compose for an account |
| `deploy/init-account.sh <account> [--plan]` | explicit one-time account initialisation |
| `deploy/preflight.py` | validation and wrapper core, Python standard library only (Python ≥ 3.11) |
| `deploy/backup.py`, `deploy/backup_reader.py` | encrypted offline backup: wrapper side and the reader that runs in the isolated reader container ([Backup](#backup)) |
| `deploy/restore.py`, `deploy/restore_worker.py` | restore: plan, staging, activation into quarantine (wrapper side) and the worker that runs in the isolated worker container ([Restore](#restore)) |
| `deploy/registry.py` | session registry, session marker, generation and the start guards ([Session registry](#session-registry)) |
| `deploy/account.conf.example` | synthetic example account file |
| `deploy/tests/` | deployment tests: `python3 -I -B -m unittest discover -s deploy/tests -t deploy` |

**One account = one Compose project `wa-<account>`** with its own account file, project, backend and egress network, bridge IP, volumes (`wa-<account>-session`, `-messages`, `-downloads`), upload directory, token file, send policy, chat policy and MCP tool groups. Nothing is shared between accounts; the preflight refuses overlapping subnets, upload directories and token files.

#### Account file

`${WA_DEPLOY_CONFIG_DIR:-${XDG_CONFIG_HOME:-~/.config}/whatsapp-mcp-deploy}/accounts/<account>.conf` — the directories `0700`, the file `0600`, owned by the user running the wrapper, one hard link, no symlink, at most 16 KiB. Real account files are never stored in the repository.

- Account id: 1–32 characters `a-z`, `0-9` and inner hyphens (no leading/trailing hyphen, no dots, slashes, spaces or shell characters); it must equal the file name.
- Format: one `KEY=VALUE` per line, comments on their own lines. No `export`, quotes, spaces, `$`, backticks, `;`, `|`, `&`, `<`, `>`, parentheses or wildcards; unknown and duplicate keys are errors. The file is **parsed, never sourced or evaluated**; every value is additionally checked against its own rule (paths, image references, CIDRs, choices, lists), so a manipulated file cannot add mounts, commands or resources: the Compose file structure is fixed and only validated values are interpolated.

| Key | Rule (default) |
|---|---|
| `ACCOUNT_ID` | required, equals the file name |
| `RUNTIME` | `podman` (rootless, local; refused when run as root) or `docker` (production); with `docker`, `DOCKER_ENDPOINT=unix:///…` is required (no implicit Docker context, no TCP/SSH endpoint; it must be an existing Unix socket). A rootful Docker socket is accepted only because it is configured explicitly; access to it equals root on the host |
| `BRIDGE_IMAGE`, `MCP_IMAGE` | `repository:tag` and/or `@sha256:…`, repository names ending in `/whatsapp-bridge` / `/whatsapp-mcp-server`; never `latest`, never implicit |
| `BRIDGE_IMAGE_ID`, `MCP_IMAGE_ID` | optional pinned image IDs `sha256:…` (recommended for production) |
| `ALLOW_DEV_IMAGES` | `false`; `true` only for local tests with `--dev` images |
| `BACKEND_SUBNET`, `BRIDGE_IP`, `EGRESS_SUBNET` | required, see below |
| `UPLOAD_DIR`, `TOKEN_FILE` | required, normalised absolute paths of `A-Z a-z 0-9 . _ -` components |
| `SECRET_MOUNT` | `compose-secret` or `bind` |
| `SEND_MODE`, `SEND_ALLOWLIST` | `none`; `allowlist` with a list; `all` is refused (non-loopback bind) |
| `CHAT_SYNC_MODE`, `CHAT_ALLOWLIST`, `ALLOW_MONITOR_WRITE` | `none`, empty, `false` |
| `MCP_TOOL_GROUPS` | empty (no tools) or a subset of `read,send,media,admin` |
| `LOG_LEVEL`, `LOG_FORMAT` | `INFO`, `text` |
| `BACKUP_DIR`, `BACKUP_RECIPIENT_FILE`, `BACKUP_SIGNING_KEY`, `BACKUP_ALLOWED_SIGNERS_FILE` | optional; only the `backup` operation needs them ([Backup](#backup)) |
| `BACKUP_MAX_*_MIB`, `BACKUP_TIMEOUT_SECONDS` | backup limits, see [Backup](#backup) |

Allowlists are never printed: `compose.sh … config` redacts them; error messages name keys, never values.

#### Networks

- **backend** (`wa-<account>-backend`): internal, IPv4 only, **without DNS service** (Podman); the bridge with a fixed address and the MCP one-off containers with dynamic addresses. It is **created by `init-account.sh`**, not by Compose (`external: true`, see [DNS isolation](#dns-isolation)). **egress** (`wa-<account>-egress`, created by Compose, with DNS): the bridge and the pairing service only. The MCP server is never attached to egress. No published ports, no host networking, no shared network namespace, no `container_name`.
- The bridge binds to its backend address (`WHATSAPP_BRIDGE_HOST=<BRIDGE_IP>`, port 8080), never `0.0.0.0`, so it is not reachable over egress (measured: from the egress network its egress address refuses port 8080, its backend address times out; the only listener is `<BRIDGE_IP>:8080`, no IPv6 listener, no published port). The MCP server gets `WHATSAPP_BRIDGE_URL=http://<BRIDGE_IP>:8080` and `WHATSAPP_BRIDGE_INTERNAL_HTTP=<BRIDGE_IP>:8080` ([Internal HTTP](#internal-http-between-containers)).
- **No IPv6:** every service sets `net.ipv6.conf.{all,default}.disable_ipv6=1`. Without it, a container on the IPv4-only networks still had an IPv6 link-local address and reached the gateway and other containers over it (measured with Podman).
- **Subnets:** canonical `A.B.C.D/P` only (no leading zeros, octal, hex or short forms; host bits zero), completely inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16, prefix **/24 to /28, /28 recommended**: gateway + bridge + up to 12 concurrent MCP containers; /29 would leave only 4 MCP addresses, shorter prefixes only raise the chance of collisions. Backend and egress must not overlap.
- **Bridge IP:** canonical, inside the backend subnet, not the network, broadcast or gateway address. The backend gateway is set explicitly to the first host address; the egress gateway is the engine default (also the first host address).
- **Conflict check (read-only, fail closed):** against every network of the engine (`network inspect`), every IPv4 route of the host's network namespace (`ip -j -4 route show table all`, including the local table; default routes are ignored), every other account file and an optional `reserved-networks.conf` (one canonical CIDR per line, e.g. VPN ranges that are not always routed). A failed or unparsable inventory denies. Under rootless Podman the container networks live in the rootless network namespace and do not appear as host routes; they are covered by the engine inventory.
- **Own networks are recognised exactly, never adopted, changed or removed.** The backend must have exactly the labels `ch.klf.whatsapp-mcp.account=<account>`, `.network=backend`, `.managed-by=init-account` (no others, no Compose project label), driver `bridge`, exactly the configured subnet with the first host as gateway, the internal flag, IPv6 off and, with Podman, `dns_enabled: false` and exactly the option `isolate=true`; a missing or non-boolean field counts as a mismatch. The egress network is recognised by name, Compose project, account and network labels, subnet and internal flag `false`. A network with an expected name that does not match, and a network carrying this account's label under another name, are errors. **A backend created by Compose before stage 07.4e (with DNS) is refused and not migrated:** it has to be removed by hand (after stopping the account) before `init-account.sh` creates the new one.

#### DNS isolation

The MCP server needs no name resolution: the bridge is addressed by its IPv4 address. The backend therefore must not offer a DNS service through which a compromised MCP server could send data out in DNS queries.

- **Podman (measured, stage 07.4d):** a network created by Compose through the Docker-compatible API always gets `dns_enabled: true` (Podman 4.9 sets it for every `bridge` network in `CreateNetwork` and offers no option to switch it off). aardvark-dns then answers on the gateway and forwards external names, even for an `internal` network (`example.com` resolved inside the MCP container). That is why the backend is created by `init-account.sh` with `podman network create --driver bridge --internal --disable-dns --subnet … --gateway … --opt isolate=true` and labels, and Compose only attaches to it.
- **Measured with Podman after the change (stage 07.4e, two accounts):** the MCP container has exactly one interface on the backend, a route only to the backend subnet, no IPv6 address (only `127.0.0.1` on `lo`), `/etc/resolv.conf` with `nameserver 127.0.0.1` (from `dns: ["127.0.0.1"]`, where nothing listens). External names do not resolve; UDP and TCP port 53 on the backend gateway are refused; 127.0.0.1:53 is refused; external resolvers (1.1.1.1, 8.8.8.8, the WSL resolver 10.255.255.254) are unreachable over UDP and TCP; the host, the LAN, 169.254.169.254, the other account's bridge, gateway and egress network, the own bridge's egress address and every IPv6 destination are unreachable. Reachable: the own bridge on `<BRIDGE_IP>:8080` and the backend gateway itself. Positive controls on the default and on the egress network reached the host and the Internet; a controlled listener in the rootless network namespace was reachable through the backend gateway.
- **What stays:** the backend gateway is an address of the rootless network namespace (Podman) or of the host (Docker); any service listening there on all addresses is reachable from the MCP container. With Podman nothing listens there except aardvark-dns on the *egress* gateways (not routed from the backend). `/etc/hosts` still contains the static entry `host.containers.internal` / `host.docker.internal` with the host's address (not reachable) and the host's search domain appears in `resolv.conf` — information, not a channel. This is measured isolation for the tested paths, not proof that no other channel exists; no absolute protection against exfiltration is claimed.
- **Docker (expected, untested — deployment gate):** Docker's embedded DNS (127.0.0.11) cannot be switched off per network. Since Docker Engine 26.0.0 (and 25.0.5, 23.0.11; CVE-2024-29018) it no longer forwards queries of containers attached only to internal networks; older engines forwarded them from the host's namespace. The preflight therefore refuses Docker Engine older than 26.0.0, and the MCP service sets `dns: ["127.0.0.1"]` (Docker's documented workaround: upstream queries are then made from the container's namespace, where nothing listens). Docker DNS isolation must be measured before production (stage 07.8).

#### Volumes, UID mapping and the upload directory

| Mount | bridge | mcp | bridge-pair |
|---|---|---|---|
| `wa-<account>-session` → `/data/session` | rw | — | rw |
| `wa-<account>-messages` → `/data/messages` | rw | **ro** | rw |
| `wa-<account>-downloads` → `/data/media/downloads` | rw | — | rw |
| `UPLOAD_DIR` (bind, `create_host_path: false`) → `/data/media/uploads` | rw | rw (temporary audio files) | rw |
| token → `/run/secrets/bridge_token` | ro | ro | ro |

The volumes are **external**: Compose never creates or removes them (`down -v` cannot delete them), which does not protect against an administrator deleting them directly. `messages.db` keeps the rollback journal (no WAL). The existing local session is not migrated.

Container UID/GID 10001 is **not** host UID 10001 under rootless Podman. `preflight.py` reads the actual mapping (`podman unshare cat /proc/self/{uid,gid}_map`), requires container root to be the current user and 10001 to be mapped (with the default `/etc/subuid` range `100000:65536`: host UID 110000), and checks owners against the mapped IDs. With `RUNTIME=docker` an identity mapping (no `userns-remap`) is assumed and marked unverified.

`UPLOAD_DIR` must be a dedicated directory per account: absolute, no symlink in any component, not `/`, a general system directory, `HOME` or a parent of it, not inside the repository, the deployment configuration or the container storage, not overlapping the token's directory or another account's upload directory; mode `0700`, owned by container UID/GID 10001. All Go and Python file checks stay in place. The upload bind mount has no `nosuid`/`nodev`: Compose drops these options from the short syntax and its long syntax has no field for them (measured). The risk is low because every container runs with `no-new-privileges` (setuid bits are ignored), without capabilities (no device nodes can be created) and the host user cannot write into the directory; a named local volume of type `bind` with `o=bind,nosuid,nodev` would apply them (measured with Podman; see *Mount hardening* under [Upload import](#upload-import), review in stage 09). The host user cannot write into it directly (that would need weaker permissions); files are placed there with `compose.sh <account> import-upload <file>` ([Upload import](#upload-import)).

#### Upload import

```bash
deploy/compose.sh account-a import-upload ~/Dokumente/rechnung.pdf
# prints: /data/media/uploads/rechnung.pdf   (the path for send_file / send_audio_message)
deploy/compose.sh account-a import-upload "Rechnung März 2026.pdf"
```

Copies exactly **one** regular file into the upload directory of exactly one account. It sends nothing, starts no container, needs no running bridge or MCP server, no WhatsApp connection and **no engine socket** (measured with the Podman socket inactive), opens no session database and takes no session lock. Output: only the container path on success (exit 0); errors name the reason but no host path, file content or token. Exit codes: **0** imported; **1** not imported by this run (nothing published; at most a private temporary file after `SIGKILL`, see below); **2** usage error; **3** *published but not confirmed* — the file exists under its final name, but a step after the publication failed (see *Outcomes after the publication* below). Exit 1 does not mean that no file of that name exists: it may have existed before or been created by another process.

- **Account:** the target is always `UPLOAD_DIR` of the named account file (strictly parsed as for every operation). Neither the command line nor inherited variables (`WHATSAPP_MEDIA_UPLOAD_DIR`, …) can choose another directory. The relevant preflight checks run first: account file, other accounts (overlapping upload directories deny), `UPLOAD_DIR` rules, no symlink in any component, type, owner = container UID/GID 10001 (mapped), mode `0700`, the actual UID/GID mapping (`podman unshare cat /proc/self/{uid,gid}_map`). Networks, volumes, images and containers are not needed and not checked.
- **Arguments:** the wrapper passes the file as one argument (no globbing, `eval` or option parsing; `--help` is a file name). Relative paths start at the working directory; `..` is refused; a trailing `/` is refused. No directories, no recursion, no URLs.
- **Source** (opened once, as the operator): every directory from `/` on is opened relative to the previous one with `O_PATH|O_DIRECTORY|O_NOFOLLOW` after an `lstat`, comparing device and inode, so **a symlink in any component** (also a parent) is refused, not resolved. The file is opened with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC` only after its type was checked (a FIFO is never opened, a FIFO swapped in never blocks); on the descriptor: regular file, same device/inode as checked, exactly one hard link, owned by the current user, size ≤ the limit. Refused: sources inside the deployment configuration, any account's upload or token directory, the container storage, `whatsapp-bridge/store` and `media`, `~/.ssh`, `~/.gnupg` and system directories — by path and by the identity of every directory on the opened path (bind-mount aliases).
- **Sensitive files:** the same name and content rules as the bridge and the MCP server (`*.db`, `*.sqlite*`, `-wal`/`-shm`/`-journal`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `id_*` keys, `.env*`, SQLite header, private-key PEM), plus `bridge_token`, `bridge.token`, `session.lock`. This is a heuristic: it does not recognise every confidential content. You are responsible for the files you import; the bridge and the MCP server keep checking every file independently.
- **Target name:** the source's base name, **unchanged** — refused instead of normalised: no `/`, `\`, NUL, control, format/bidi, private-use, unassigned or line-separator characters, not `.`/`..`, no leading `.` or `-`, no leading/trailing white space, Unicode NFC only, at most 255 bytes, no sensitive name. Names with spaces and other Unicode are fine.
- **Size:** `WHATSAPP_MEDIA_MAX_UPLOAD_BYTES` = 64 MiB, the default of bridge and MCP server; `compose.yaml` does not override it, so it is the limit of every account (a test keeps the three in sync). Checked before copying and enforced while copying (streamed in 1 MiB blocks, never more than limit + 1 byte read).
- **Writing:** with rootless Podman a helper (`deploy/upload_import.py`, standard library) runs in the user namespace (`podman unshare`) and reads the **already opened** source descriptor from its stdin — it never opens the source path. It opens `UPLOAD_DIR` again without following symlinks and requires the device and inode checked before, type directory, owner 10001:10001 and mode `0700`. It creates an exclusive temporary file `.import-<random>.partial` (`O_CREAT|O_EXCL|O_NOFOLLOW`, `0600`), sets owner 10001:10001 (`fchown`) and mode `0600` (`fchmod`), copies, `fsync`s, verifies that the source is unchanged (device, inode, size, mtime, ctime) and that the temporary file has the same length and SHA-256 as what was read, owner, mode and one link, checks the content rules again and only then **publishes** it with `renameat2(RENAME_NOREPLACE)` (fallback on filesystems without it: `link` + removal of the own temporary name; both never replace), then `fsync`s the directory. A partially written or unverified file is never visible under its final name.
- **Name collisions:** an existing file (or symlink) with the same name → error, nothing changed: no overwrite, no automatic numbering, no renaming or deleting of existing files. Of two concurrent imports with the same name exactly one succeeds (tested: 15 rounds of two helpers; measured with two wrappers on Podman).
- **Errors and interruption:** on every controlled error and on `SIGTERM`, `SIGINT` or `SIGHUP` the helper removes **only its own** temporary file — same name and same inode as its descriptor; nothing else is ever removed. `podman unshare` does not forward signals (measured: podman exits with code 0 and leaves its child running), so the wrapper runs the helper in its own process group and sends these signals to the whole group, then waits for the helper's answer (measured with the real `podman unshare`: `interrupted`, nothing left). A source that changes detectably during the import (size, mtime, ctime, content read twice) aborts it; this is no guarantee of an immutable snapshot against arbitrary concurrent manipulation. **`SIGKILL`** of the helper leaves a private `0600` file `.import-<32 hex>.partial` owned by 10001 in `UPLOAD_DIR`; it is never listed or sent automatically (bridge and MCP open upload files only by an explicitly given name) and is not removed automatically by name pattern. Remove it deliberately, after making sure no import is running: `podman unshare rm -- '<UPLOAD_DIR>/.import-<…>.partial'`. If the **wrapper** is killed with `SIGKILL`, the helper may still finish and publish the file.
- **Outcomes after the publication** (exit 3, message names the container path, never "nothing was imported"; never retried, never overwritten):
  - *two hard links* (only with the `link` fallback, when removing the temporary name failed): the final name and `.import-<32 hex>.partial` are the same inode. The bridge and the MCP server refuse files with more than one link, so such a file cannot be sent until the temporary name is removed deliberately (`podman unshare rm -- '<UPLOAD_DIR>/.import-<…>.partial'`, after checking that both names have the same inode, e.g. with `podman unshare stat -c %i`).
  - *persistence not confirmed*: the `fsync` of the upload directory failed after the publication. The file is visible and complete, but a host crash right afterwards may lose its directory entry.
  - *final name not verified*: after the publication the final name no longer showed the written inode with one link (e.g. changed concurrently inside the user namespace), or an unexpected error occurred after the publication.
  A `SIGTERM`/`SIGINT`/`SIGHUP` that arrives after the publication is ignored (the import is complete; exit 0). If the wrapper's timeout (600 s) stops the helper, the helper's own answer counts: a file it had already published is reported as such.
- **Link fallback and `SIGKILL`:** between `link` and the removal of the temporary name (signals blocked) the file briefly has two links; the bridge and the MCP server refuse it during that window instead of relaxing their check. A `SIGKILL` exactly there leaves both names on one inode (tested); nothing repairs or removes it automatically — handle it as described for *two hard links*. With `renameat2` (Linux ≥ 3.15 on ext4, xfs, btrfs, tmpfs and others) this window does not exist.
- **Concurrent use:** the MCP server and the bridge open upload files by explicit name only; they never see a temporary file under a final name. Imports into different accounts are independent (separate directories, refused overlaps).
- **Docker:** no user namespace helper; the import must run as the owner of `UPLOAD_DIR`, i.e. UID/GID 10001 (e.g. a dedicated service account), otherwise it is refused. The Docker daemon socket is never used as a substitute for file permissions. **Untested** (stage 07.8).

**Mount hardening (not changed, review in stage 09):** a named local Podman volume `type=none,o=bind,nosuid,nodev,noexec` over a synthetic upload directory, mounted into a read-only container without capabilities, gave `nosuid,nodev` (owner 10001:10001, mode `0700`, writable as before), but **not** `noexec` (measured, Podman 4.9.3). Using it would need a fourth external volume per account, changes to `init-account.sh`, `preflight.py` and `compose.yaml` and a migration of existing upload directories; this is decided against for now (no fourth volume kind, no migration) and remains a review item of stage 09. The risk stays mitigated by `no-new-privileges`, `cap_drop: ALL` and the host user's lack of write access.

#### Backup

```bash
deploy/compose.sh account-a stop-bridge                  # the backup never stops anything itself
deploy/compose.sh account-a backup --plan                # read-only checks
deploy/compose.sh account-a backup                       # session, messages.db, account file
deploy/compose.sh account-a backup --include-downloads   # plus completed downloads
```

**Status (stage 07.7b, extended in 07.7c):** implemented; tested with synthetic accounts and throwaway keys only — automated tests (`deploy/tests/test_backup.py`: real `age` and `ssh-keygen`, the real reader as a local process, synthetic engine), 19 targeted mutations, and an acceptance with rootless Podman 4.9.3, the 07.4h release images and two synthetic, never paired accounts. Restore, session registry, marker and generation: see [Session registry](#session-registry) and [Restore](#restore) (07.7c). **Not implemented:** update and rollback, scheduling, retention. **`RUNTIME=docker` is refused** until the Docker acceptance (07.8). Real sessions and keys: 07.7f.

**Configuration** (account file; without the three file keys only `backup` refuses, nothing else changes):

| Key | Rule (default) |
|---|---|
| `BACKUP_DIR` | absolute path (`~/.local/state/whatsapp-mcp-backups`, resolved from `HOME`, no shell expansion). Created `0700` if missing (only the last component; its parent must exist, be yours and not group/other writable); an existing one must be a private directory of yours. No symlink in any component; not `/`, `HOME` or a system directory; must not overlap the deployment configuration, the repository, the container storage, `~/.ssh`, `~/.gnupg`, any account's upload or token directory. Local filesystem only (`ext4`, `xfs`, `btrfs`, from `/proc/self/mountinfo`): network and FUSE filesystems such as CIFS are refused |
| `BACKUP_RECIPIENT_FILE` | required for `backup`: 1–16 age **X25519** recipients (`age1…`, one per line, `#` comments; several for key rotation). Plugin and SSH recipients and passphrases are refused; a private age key (`AGE-SECRET-KEY-…`) in it is refused — the restore key never belongs on the backup host |
| `BACKUP_SIGNING_KEY` | required: an **unencrypted** OpenSSH Ed25519 private key (`ssh-keygen -t ed25519 -N '' -f …`): no prompt is possible, so it is protected by its file permissions and a dedicated user; no ssh-agent is used |
| `BACKUP_ALLOWED_SIGNERS_FILE` | required: lines `whatsapp-mcp-backup namespaces="whatsapp-mcp-backup" ssh-ed25519 <key>` (no other identity, option or key type); must contain the signing key's public key; kept independently of the backups |
| `BACKUP_MAX_SESSION_MIB` | 256 (1–1024): `whatsapp.db` |
| `BACKUP_MAX_MESSAGES_MIB` | 1024 (1–4096): `messages.db` |
| `BACKUP_MAX_DOWNLOADS_MIB` | 2048 (1–16384): all downloads together |
| `BACKUP_MAX_MEDIA_FILE_MIB` | 64 (1–1024): one download |
| `BACKUP_MAX_TAR_MIB` | 4096 (1–32768): the plaintext TAR stream including headers, padding and manifest |
| `BACKUP_TIMEOUT_SECONDS` | 600 (60–7200): the whole run |

Fixed: account file 16 KiB, `MANIFEST.json` 1 MiB, 100 000 downloads, member names ≤ 99 bytes. Key files are opened without following links and must be regular files of yours with one link (signing key: no group/other bits; the public files: not group/other writable), outside `BACKUP_DIR`, the repository and every upload directory, in a directory that is yours and not group/other writable. They are opened once and used through these descriptors (`/dev/fd/N`), never by path again.

**`--plan`** is read-only: it creates no directory or file, takes no lock, uses no private key (the signing key is checked by its metadata only) and starts no container. It checks the configuration, the public key files, volumes, images and the offline state; everything that needs the reader (session lock, journals, integrity, device count, schema versions, sizes) is shown as `NOT CHECKED`. It claims no integrity, exact size or freshness.

**Offline preconditions** (under the account lock, the same lock as `start-bridge`, `stop-bridge` and `pair`; busy → refused): every volume exists with this account's labels, owner 10001 and mode `0700`; the images pass the usual checks; **no container of this engine that mounts one of the account's three volumes may hold it** (the same rule as for the session: running, created, restarting, or stopped but restartable count; a bridge stopped with `stop-bridge` does not) — this also covers MCP one-offs and pairing; an unclear container assignment refuses. The backup never stops or starts the bridge or any other container. The rules of `start-bridge`, `pair`, `run-mcp` and `import-upload` are unchanged; while the reader runs, `start-bridge` and `pair` refuse because it mounts the session volume (and the bridge could not take the session lock).

**Reader container:** created with `podman create` from the verified MCP image (by ID, no build, no pull): `--rm --interactive --network none --log-driver none --user 10001:10001 --read-only --read-only-tmpfs=false --cap-drop ALL --security-opt no-new-privileges --pids-limit 32 --memory 512m --no-hosts`, entrypoint `/usr/local/bin/python3`, labels `ch.klf.whatsapp-mcp.role=backup-reader` and `.backup-of=<account>`. Mounts, all read-only: `deploy/backup_reader.py` (single file), the session and messages volumes, the downloads volume only with `--include-downloads`. Never: the upload directory, the token, a key, an engine socket, the repository or `HOME`. Before it starts, its actual configuration (`podman inspect`, including Podman's `CreateCommand`) is compared field by field — command, image ID, user, TTY, environment (only the image's variables plus the engine's own), read-only root, network `none`, log driver `none`, capabilities, `no-new-privileges`, privileged, ports, devices, tmpfs, auto-remove, restart policy, PIDs limit and exactly the expected mounts — and the volumes are inventoried again (`podman create` silently creates a missing volume; such a volume has no labels and is refused). Any difference: the unstarted container is removed by its ID (`podman rm`, not forced; the only removal the backup ever makes, of its own never-started container) and nothing is backed up. It is started attached (`podman start --attach --interactive`, stdin: the run description; stdout: the archive). With `--log-driver none` nothing of the stream reaches a container log.

**Reader (`deploy/backup_reader.py`, inside the container):** opens the volume directories without following links (owner 10001, `0700`), takes the bridge's session lock (`flock(LOCK_EX|LOCK_NB)` on `session.lock`, which must exist and be a private file of 10001) and holds it until it exits; refuses SQLite `-journal`, `-wal` or `-shm` files and any unexpected entry in the session and messages volumes; opens each file with `O_NOFOLLOW` relative to its directory (regular, one link, owner 10001, `0600`); opens both databases read-only with `immutable=1` through the checked descriptor; requires `PRAGMA integrity_check` = `ok`, exactly one `whatsmeow_version` row and **exactly one device** (only the count is recorded); computes a schema fingerprint of `messages.db` (it has no schema version: `UNVERSIONED`); checks every file's device, inode, size, mtime, ctime, owner, mode and link count before and after reading and the directory listings at the end. Downloads: completed regular files only (names `[A-Za-z0-9][A-Za-z0-9._-]*`, sorted); `.partial-*` files are excluded and counted; links, directories and other files refuse. **No byte is written before every check passed.** Errors are fixed codes (`reader: <code>` on stderr), never tracebacks or paths.

**Archive (stream format 1):** uncompressed, restricted ustar: `session/whatsapp.db`, `messages/messages.db`, `config/account.conf`, `downloads/<name>` (only with `--include-downloads`), `MANIFEST.json` last; regular files only, mode `0600`, uid/gid 10001, no links, directories, PAX or GNU extensions. The account file comes from the wrapper (which already read and parsed it; it is passed to the reader on stdin) and is refused if it looks like it contains a token or key (64-hex strings without `sha256:`, `AGE-SECRET-KEY-`, PEM, SSH public keys, `Bearer`; also in comments — a heuristic). Never included: `session.lock`, journals, temporary files, uploads, the token, keys, logs, audit files.

**Manifest (`MANIFEST.json`, inside the encrypted archive):** format and version, backup UUID, account id, time in UTC and Europe/Zurich, deployment revision and dirty flag, `MIN_REVISION`, policy version, SHA-256 of the reader, both full image IDs with their OCI and build labels, whatsmeow schema and compat version, device count, `messages.db` schema fingerprint and `UNVERSIONED`, the included and excluded components with reasons, every member with path, type, size, SHA-256, mode and mtime, integrity results, offline/journal/lock status, `complete: true`, and **`session_freshness: UNVERIFIED`** (S8: the session generation is partial, so no backup is demonstrably current). Format 2 (since 07.7c) adds `session_registry`: `REGISTERED` with the instance id, the generation and `OBSERVED`, or `UNREGISTERED` (no generation, `NONE`); an unregistered account can still be backed up, but only if its session volume has no marker. No phone numbers, JIDs, identity fingerprints, keys or recipients.

**Pipeline:** reader → wrapper → `age --encrypt --recipient …` → staging file; streamed in 1 MiB blocks, never buffered completely. On its way the wrapper checks the stream itself (`StreamValidator`: header checksums, member order and names, per-member and total limits, padding, end of archive) and finally compares the manifest with the SHA-256 and size of every archived byte and the account file it sent. Every exit status and a premature end are checked. On a timeout, `SIGTERM`, `SIGINT` or `SIGHUP` the wrapper kills its own reader container (`podman kill`), the attach client and `age`, and waits for them; nothing is retried. The staging directory is created only with the first byte of a valid stream, so a refusal by the reader leaves nothing behind.

**Publication:** `BACKUP_DIR/<account>/.staging-<uuid>/backup.tar.age` (created `O_EXCL`, `0600`) → `fsync` → `ssh-keygen -Y sign -n whatsapp-mcp-backup` (no agent, no prompt) → `backup.tar.age.sig` (`O_EXCL`, `0600`, `fsync`) → `ssh-keygen -Y verify` against `BACKUP_ALLOWED_SIGNERS_FILE` → `fsync` of the staging directory → `renameat2(RENAME_NOREPLACE)` to `BACKUP_DIR/<account>/<UTC>-<uuid>/` → `fsync` of the account directory → final verification (same directory and file inodes, exactly the two files, SHA-256 and signature again). A filesystem without `RENAME_NOREPLACE` is refused (no check-then-rename fallback); an existing target is never overwritten. Nothing is ever deleted automatically: a staging directory left by a failure is reported with its path and must be removed deliberately.

Output: the published directory on stdout; on stderr the size and SHA-256 of `backup.tar.age`, the verified signature and the member count. Exit codes:

| Code | Meaning |
|---|---|
| 0 | published and verified |
| 1 | failed, nothing published, no staging left |
| 2 | invalid configuration or invocation |
| 3 | published but not confirmed (the directory exists under its final name; check it before relying on it) |
| 4 | security refusal (bridge or another container holds a volume, lock busy, journal present, unsafe file, unexpected reader container configuration, secret-looking account file) |
| 5 | failed after the staging directory was created; nothing published, staging left in place |

**Checking a backup (manual):** `ssh-keygen -Y verify -f <allowed_signers> -I whatsapp-mcp-backup -n whatsapp-mcp-backup -s backup.tar.age.sig < backup.tar.age`. Decrypting needs the offline restore key; never extract a decrypted archive to disk — use `restore --stage` ([Restore](#restore)), which keeps the plaintext in pipes and isolated staging volumes.

**Measured (rootless Podman 4.9.3, synthetic accounts and data, stage 07.7b):** default backup and backup with downloads published and verified; decrypted in memory only: member order, every SHA-256 equal to the source files and to the manifest, the account file byte-identical, `UNVERIFIED`; sources unchanged (hash, size, mtime, ctime, inode, mode, owner, link count); no plaintext in the backup directory; ~810 MB in 6 s at 42 MB peak memory of the wrapper (streaming); an interrupted run (SIGTERM during the stream) ended with exit 5, the staging directory with a partial encrypted file left, no reader container or process left; session lock held by another process, a journal or WAL file, a created container on the messages volume and a held account lock each refused (exit 4) without leaving anything; a second account was backed up independently. The engine socket was not needed (the wrapper uses the `podman` CLI).

**Limits:** offline consistency relies on the wrapper's container inventory of this engine and on the cooperative session lock: a process outside the engine, a bridge older than 07.4f or a privileged host process are not covered. `deploy/backup_reader.py` is mounted from the checked-out repository; its SHA-256 is recorded in the manifest, but a change of the file between the hash and the container start is not detected. The secret check of the account file is a heuristic. Under rootless Podman with cgroups v1 the memory and PIDs limits of the reader may not be enforced. A valid signature proves the origin from a holder of the signing key, not the currency or correctness of the session (S10); a compromised backup host can still sign. Key rotation procedures and restores on another host follow with 07.7d–07.7g.

**Since stage 07.7c** the backup also records the session registry binding (manifest format 2, below) and accepts a session volume with the session marker `session.instance`; the marker is checked (private regular file of 10001, one link) but **never archived** — an activated restore gets a new marker. Format-1 backups of 07.7b stay readable.

**Since stage 07.7d** the reader also accepts and checks the bridge's start counter `session.generation` (never archived; a restored copy starts its own count), the registry observes it before the backup, and a backup of a registered instance writes a **backup proof** after the stream, the manifest and the published signature were verified: `<config dir>/registry/backup-proofs/<account>/<backup-uuid>.json` (`0600`, created exclusively, never replaced or deleted automatically) binding backup id, directory, ciphertext and signature SHA-256, size, account, instance, registry generation, start counter and the image pair of the backup run — no keys, identities, tokens or database digests. If the proof cannot be written (for example because the generation moved during the backup), the backup is published and valid but exits 3 and never counts as mandatory backup. Backups without proof (07.7b/07.7c, unregistered sessions) never count.

#### Session registry

```bash
deploy/compose.sh account-a session --status                 # instances and restores of the account
deploy/compose.sh account-a session --register               # explicit registration (and marker migration) of a stopped session
deploy/compose.sh account-a session --retire <instance-id>   # explicit retirement; deletes nothing
```

**Status (stage 07.7c):** implemented; tested with synthetic accounts only (automated tests, mutations, rootless Podman acceptance). **Existing (paired) sessions are not migrated**: an account set up before 07.7c has no registry entry and no marker, and `start-bridge`, `pair` (on a non-empty session) and `run-mcp` now **refuse** it until `session --register` was run for it explicitly. There is no legacy exception and no automatic migration. The two paired test accounts are migrated deliberately in the controlled recovery acceptance (07.7f).

**Registry:** one JSON file per deployment configuration directory, `<config dir>/registry/registry.json` (directory `0700`, file `0600`, one link, yours; ≤ 4 MiB, ≤ 10 000 entries), changed only under the host-wide lock `<config dir>/run/_registry.lock` (waits up to 15 s) and replaced atomically (exclusive temporary file, `fsync`, `rename`, `fsync` of the directory) with a revision check against lost updates. Lock order: `_init` → account locks (sorted) → `_registry` → `_tokens`. It contains only random instance and restore ids, volume identities (name, device, inode, creation time), lifecycle states, generation counters, bridge container snapshots (ID, `StartedAt`, restart count, running) and backup references (path, ciphertext SHA-256, backup UUID) — **never** phone numbers, JIDs, LIDs, identity fingerprints, tokens or keys. It is parsed strictly (duplicate keys, unknown fields, contradictions such as one volume in two live instances or two live instances of one account are refused).

**Fail closed:** a missing registry counts as empty only on a first installation (no registry directory **and** no marker in any account's session volume). A missing file in an existing directory, invalid JSON, wrong permissions, a symlink, contradictions or markers without a registry refuse every operation that needs it (`start-bridge`, `pair`, `run-mcp`, `backup`, `restore`, `session`) — the registry is never repaired, reset or recreated automatically. Recover it from your own copy; temporary files of an interrupted update (`.registry-*.tmp`) are reported by `session --status` and never removed automatically.

**Session marker:** `<session volume>/session.instance`, one line `whatsapp-mcp-session-instance 1 <32 hex>`, a private file of container UID 10001, written exclusively (`O_EXCL`, `fsync`) by a helper in the user namespace while it holds the bridge's session lock. It holds **no identity** and proves nothing on its own (copying a session copies the marker); it is always checked together with the registry entry and the identities of the account's current volumes. A missing, invalid or different marker refuses the start; a missing marker is never recreated automatically.

**Instance states:** `registering` (registration not finished), `active`, `activating` (restore activation not finished), `quarantined` (restored), `retired`, `unknown`, `updating` / `rollback_pending` (an update or rollback not finished, 07.7d). **Only `active` may be started**: `start-bridge`, `pair` and `run-mcp` check, under the account lock, that the account has exactly one live instance, that its volumes are the registered ones (a replaced or recreated volume refuses) and that the marker matches. An unregistered account may only `pair` into an empty (or lock-only) session volume — a new pairing — which then has to be registered before `start-bridge`:

```bash
deploy/compose.sh account-a pair
deploy/compose.sh account-a session --register
deploy/compose.sh account-a start-bridge
```

**`session --register`** (explicit; this is also the migration of an existing, paired session): under the account lock, offline (no container of the engine may hold the account's volumes; the bridge stopped with `stop-bridge` is fine), the session volume holds a session (`whatsapp.db`), no marker exists, the account has no live instance and the volumes were never registered before (a retired instance is never registered again). The entry is written as `registering`, then the marker, then the state becomes `active`; if writing the marker fails, the instance stays `registering` (blocked) until it is retired explicitly.

**`session --retire <instance-id>`:** explicit, offline; the instance becomes `retired` for good — never started, never registered again. Nothing is deleted: volumes, marker and backups stay. This is the only way to release a restore that may duplicate the instance (below).

**Generation (S1, partial):** a counter per instance, raised at least once whenever the session may have been used since the last observation: before every `start-bridge` and `pair` through the wrapper, and whenever the account's bridge container (ID, `StartedAt`, restart count, running) **or the bridge's own start counter `session.generation` in the session volume** (07.7d, [Schema guard and start counter](#schema-guard-and-start-counter); read by the marker helper) differs from the last observation or cannot be read (automatic engine restarts, direct starts, crashes, replaced containers, bridges run directly on the volume, unclear states count conservatively; an unsafe counter or a leftover temporary counter file is unreadable and refuses). A backup records it with `OBSERVED`; equal generations mean only "no use was observed in between". Since 07.7d, starts of a 07.7d bridge on this volume are seen also when they happened outside this engine; still **not** seen: bridges built before 07.7d, a copy of the volume used elsewhere and copied back, privileged host processes. WhatsApp-side state (ratchets, pre-keys) is not covered at all. Therefore no backup or restore is ever classified as *current*: the freshness of a restore is `OUTDATED` (the instance's generation moved on) or `UNKNOWN`, never `CURRENT`. An update and a rollback observe the generation like a start; the mandatory backup of an update counts only while neither the registry generation nor the start counter changed since (S8, [Update and rollback](#update-and-rollback)).

#### Restore

```bash
deploy/compose.sh account-r restore --plan  <BACKUP_DIR>/<account>/<UTC>-<uuid>                  # read-only, no key
deploy/compose.sh account-r restore --stage <BACKUP_DIR>/<account>/<UTC>-<uuid> --identity <age-identity-file>
deploy/compose.sh account-r restore --status   <restore-id>
deploy/compose.sh account-r restore --activate <restore-id> [--compare-identity]
```

`account-r` is the **target** account; it may be the backup's own account (after its volumes were emptied deliberately or recreated by `init-account.sh`) or another, dedicated account. **Status (stage 07.7c):** implemented for `RUNTIME=podman`; synthetic accounts, data and throwaway keys only. `RUNTIME=docker` is refused (07.8). Real sessions and keys: 07.7f. Not implemented: releasing a quarantined instance, scheduling, retention, remote storage.

**Keys:** the target account file needs `BACKUP_ALLOWED_SIGNERS_FILE` (the independently kept trusted signers; never taken from a backup); `BACKUP_RECIPIENT_FILE` and `BACKUP_SIGNING_KEY` are not needed. The private age identity (`AGE-SECRET-KEY-1…`, X25519 only, no plugins) is passed explicitly with `--identity`, only to `--stage`; it must be a private file of yours (`0600`/`0400`, one link, no symlink) outside every backup directory, upload directory and the repository. It is opened once and handed to `age` as a descriptor; it never enters a container, the registry, a log or the command line of another process. Keep it offline and provide it only for the restore.

**`--plan`** (no private key, no lock, no volume, no registry change, no container): the directory form `<account>/<UTC>-<uuid>` (the names are not trusted), a private directory of yours with exactly `backup.tar.age` (age format, within the size limit) and `backup.tar.age.sig`, the SSH signature against `BACKUP_ALLOWED_SIGNERS_FILE` in namespace `whatsapp-mcp-backup`, images, registry readability and the target volumes. Decryption, manifest, integrity, schema, identity and freshness are shown as `NOT CHECKED`. A `.staging-*` directory is refused (exit 4).

**`--stage`:**

1. The ciphertext is copied once into an **unnamed** private file (`O_TMPFILE` in `<config dir>/restore-work`, a local filesystem; no fallback) while its size and identity are checked. The SSH signature is verified over **exactly this copy** — before anything is decrypted — and `age` decrypts **exactly this copy**; a backup file changed or replaced after the check has no effect (measured: in-place overwrite and rename of the original during the decryption; the restore used the verified bytes). The copy disappears with its descriptor.
2. Under the account lock: images verified, registry readable (fail closed). The restore is recorded as `staged_incomplete` with the first valid decrypted block, before anything is created.
3. Three **new** staging volumes `wa-<account>-rs-<restore-id[:12]>-{session,messages,downloads}` (labels `ch.klf.whatsapp-mcp.restore-id`, `.restore-of`, `.volume`, `.managed-by=restore`, no account label, so no account operation uses them). An existing volume of that name is never adopted; each new mountpoint must be an empty directory before it gets owner 10001 and `0700`; its identity is recorded.
4. One worker container (`deploy/restore_worker.py` and `deploy/backup_reader.py` mounted read-only from the repository) created from the verified MCP image with `--rm --interactive --network none --log-driver none --user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges`, PIDs and memory limits as the backup reader, no TTY, no token, no key, no upload directory, no socket, no other volume. Before it starts, its configuration is compared field by field (as for the backup reader) and the volume identities are checked again before and after `podman create` (which silently creates missing volumes); any difference removes the never-started container.
5. The plaintext exists only in pipes: `age` → `StreamValidator` in the wrapper (header checksums, member order and names, per-member and total limits, padding, end of archive) → the worker, which validates the same stream again and writes only `session/whatsapp.db`, `messages/messages.db` and `downloads/<name>` into the empty staging volumes (`O_CREAT|O_EXCL|O_NOFOLLOW`, relative to directory descriptors, owner 10001, `0600`, `fsync`). Names outside the fixed set, links, directories, traversal, oversize members, data after the end and anything after `MANIFEST.json` are refused. The archived account file and the manifest are **never written**; the account file is only validated as a reference (strict parser, known keys only, no secret-looking content — a heuristic that cannot find every secret in free text; nothing of it is adopted).
6. The worker reads every written file back (size and SHA-256 against the stream), checks the directory listings, opens both databases read-only (`immutable=1`) with `PRAGMA integrity_check`, requires the rollback journal (no WAL), determines the schema verdict (below) and returns only counts, verdicts and a content digest. The wrapper compares this digest with the stream it validated, checks the manifest strictly (known format versions 1 and 2, exactly the known keys, `session_freshness: UNVERIFIED`, members = archived bytes, account and UUID = directory name) and the staging volume identities, and only then records `staged_validated` with the freshness `OUTDATED` or `UNKNOWN`.

Any error or interruption (`SIGTERM`, `SIGINT`, `SIGHUP`, `BACKUP_TIMEOUT_SECONDS`) kills the wrapper's own `age` and worker, leaves the restore `staged_incomplete` with its reason and exits 5 — never activated, never continued, never retried; its volumes are **never deleted automatically** (measured: SIGTERM during an 810 MB stage, exit 5, no `age`, worker or container left).

**Schema compatibility (S5):** the only supported session schema is the one the current bridge writes: whatsmeow version 16 / compat 8 with exactly its table and column set and exactly one device. `messages.db` has no schema version; it must match the schema the current bridge creates (SHA-256 fingerprint of tables and columns, `user_version` 0, rollback journal). The expected `messages.db` schema is a **hand-maintained copy** in `deploy/restore_worker.py`; a test compares it with the bridge source and fails when the bridge schema changes, so it must be updated together with any bridge schema change. A backup with another schema is staged (so it can be inspected) but marked `unsupported` and **never activated**; nothing is migrated. Since 07.7d the bridge itself refuses every other schema at start before anything is written ([Schema guard and start counter](#schema-guard-and-start-counter)); both checks use the versioned rule in `testdata/schema_compat.json`.

**`--activate`** (explicit, never automatic; takes the target's and, if it is configured here, the source account's lock):

- The target account file must be in **quarantine configuration**: `SEND_MODE=none`, `SEND_ALLOWLIST` empty, `CHAT_SYNC_MODE=none`, `CHAT_ALLOWLIST` empty, `ALLOW_MONITOR_WRITE=false`, `MCP_TOOL_GROUPS` empty; its own unique token ([Token uniqueness](#token-uniqueness)); verified images; both accounts offline.
- The target's canonical volumes must exist (run `init-account.sh`) and be **empty** — a restore never overwrites anything and never removes old volumes; volumes registered before are never reused.
- Only a `staged_validated` restore with a `supported` schema; the staging volumes unchanged and not in use.
- **Duplicate protection (S6):** refused while any not retired instance may hold the same WhatsApp session — conservatively by lineage: the source account's instance, every instance restored from a backup of the source account, the backup's origin instance and everything restored from it. An **unregistered** session in the source account also refuses (register and retire it first). A backup of an unregistered session — every manifest format 1 backup of 07.7b and every format 2 backup with origin `UNREGISTERED` — can be staged and validated but is **never activated**, also after the source was registered and retired: its original cannot be traced (a new pairing is preferred). The original must therefore be retired explicitly (`session --retire`) before a copy can be activated; two restored copies of one source never coexist either.
- `--compare-identity` (optional, in addition, never instead): one isolated compare container per other account with a session compares the public device features (JID user part, LID user part, account signature key) under a random in-memory HMAC key; only the verdict is shown. `SAME` and `UNTESTED` (no comparable feature, unreadable) refuse — **UNTESTED never counts as DIFFERENT**. Different JID namespaces alone prove nothing.
- The new instance is recorded as `activating`; the worker copies the staging set into the empty canonical volumes (staging read-only, `O_EXCL`, hashes, integrity and schema again, content digest = the staged one); then the marker is written and the instance becomes **`quarantined`**, the restore `activated`. The staging volumes stay. Any failure leaves the instance `activating` (blocked) and exits 5; nothing is rolled back or deleted automatically — retire it after checking.

**Quarantine (S7):** a quarantined instance is never started, paired, connected or served: `start-bridge`, `pair` and `run-mcp` refuse it regardless of the account file, so changing the configuration cannot lift it. Releasing a restored session is **not implemented**; the safe path is a new pairing. Backups of a quarantined instance are allowed (they record it).

**Exit codes:** 0 done; 1 failed, nothing created; 2 invalid configuration or invocation; 4 security refusal (signature, tampering, duplicate, schema, quarantine configuration, non-empty target, unclear state), nothing changed; 5 interrupted or failed after resources were created (restore `staged_incomplete` or instance `activating`, resources left in place).

**Resources:** the unnamed ciphertext copy needs the backup's size in `<config dir>/restore-work` during the stage; every staged restore keeps three volumes with the plaintext size, and an activation copies it again. Nothing is removed automatically: remove staging volumes of restores you no longer need deliberately (`podman volume rm wa-<account>-rs-…`, after `restore --status`).

**Measured (rootless Podman 4.9.3, synthetic accounts, data and keys, stage 07.7c):** restore plan without a key; default and downloads backups staged, every staged file byte-identical to the source files, integrity `ok`, rollback journal; a 07.7b format-1 backup (810 MB) staged in 5.3 s at 46 MB peak memory of the wrapper, small backups in about 1.2 s, an activation in 2.2 s; tampered ciphertext and a signature in another namespace refused before decryption with nothing created; the backup file overwritten and replaced while `age` ran without effect; an interrupted stage left `staged_incomplete` volumes that activation refuses; activation refused while the original was live (lineage and `SAME`), with an `UNTESTED` comparison and with an unsupported schema; after the explicit retirement the restore was activated as `quarantined` and `start-bridge`, `pair` and `run-mcp` refused it; a backup of a registered session with marker did not archive the marker; every container started during the acceptance was a worker or reader from the MCP image (no bridge, no MCP server, no network); the original backups were unchanged; the engine socket was not needed.

**Limits:** all checks cover this configuration directory and this engine only. Direct engine commands (starting a container on restored volumes, copying volumes), other configuration directories and other hosts are not covered: a copy restored elsewhere is not known to this registry, and the marker does not stop it. The identity comparison sees only the other accounts of this configuration directory. The worker files are mounted from the repository (the same hash/start race as the backup reader). Generation and freshness are partial (see [Session registry](#session-registry)); a valid signature proves neither currency nor correctness. Restores with real sessions and keys, the migration of paired accounts and Docker Engine are not accepted yet (07.7f, 07.8).

#### Update and rollback

```bash
deploy/compose.sh account-a stop-bridge
deploy/compose.sh account-a backup                          # mandatory backup, with the old images in the account file
# then set BRIDGE_IMAGE / MCP_IMAGE (and the *_IMAGE_ID pins) to the new local pair yourself
deploy/compose.sh account-a update --plan                   # read-only
deploy/compose.sh account-a update --apply
deploy/compose.sh account-a start-bridge                    # creates the new container; the schema guard checks first
deploy/compose.sh account-a rollback --plan | --apply       # images only, to the recorded previous pair
deploy/compose.sh account-a update --resolve <operation-id> # after an interrupted update or rollback
```

**Status (stage 07.7d):** implemented for `RUNTIME=podman`; synthetic accounts, a fake bridge and throwaway keys only. `RUNTIME=docker` is refused (07.8). Nothing here pulls, builds, tags or deletes an image, changes a pin, starts a container, connects to WhatsApp, restores a database, resets a generation, releases a quarantine or retries anything; there is no `--force`, `--skip-backup` or `--ignore-generation`.

**Target:** always the pair in the account file, verified like every start (both local, same revision, build context and kind, policy version, the schema-compat label of this checkout, `linux/amd64`, descendant of `MIN_REVISION`, pinned IDs if set) plus user `10001:10001`; full image IDs are used throughout. Labels are metadata only; the bridge's schema guard stays binding.

**`--plan`** (read-only, no lock needed) shows: registry, marker and instance state (`active` only), unfinished operations, the old bridge container (must be stopped explicitly and not restartable by the engine; a running bridge is never stopped here), every other container holding the volumes, the bridge start counter, the generation as an update would observe it, current and target image IDs, the schema labels of the current and the target bridge image (different labels refuse; an unlabelled current image is `UNKNOWN`), the mandatory backup, the pair a later rollback would return to, the configuration differences of the new container, the log export, free disk space (≥ 64 MiB) and what cannot be checked (`NOT CHECKED`: the databases, which the target bridge checks itself; `UNKNOWN`: whether WhatsApp accepts the target client version). Exit 0 ready, 4 refused.

**Mandatory backup (S8):** an update needs a backup proof ([Backup](#backup)) of this instance whose registry generation **and** bridge start counter equal the current ones (no start of any kind since, also none outside this engine by a 07.7d bridge) and whose bridge image is the current container's. The backup files are checked again (exactly the two files, ciphertext size and SHA-256 and signature digest equal to the proof, SSH signature valid against `BACKUP_ALLOWED_SIGNERS_FILE`); it is not decrypted — no private key on the host — because its manifest was validated when it was made. A backup taken after the account file was changed to the new images does not count (take it first).

**`--apply`** (account lock; `SIGINT`/`SIGTERM`/`SIGHUP` ignored during the state changes): everything of `--plan` again, then: export the old container's logs (below; a failure refuses, exit 1, nothing changed) → one registry lock: re-check instance, container snapshot and start counter (any change refuses), observe the generation, write the deployment record `<config dir>/registry/deployments/<account>.json` (state `updating`/`rollback_pending`, operation id, old container, target, previous pair, backup id, log export) and set the instance to `updating`/`rollback_pending` → remove exactly the verified old bridge container (`podman rm` by full ID, re-checked: same ID, stopped, not restartable; never `-f`; volumes, session, backups untouched) → record the pair as current and the old one as previous, instance `active` again. The new container is **not** created here: a created, never started container counts as holding the session and would block backups and `start-bridge`; `start-bridge` creates it from the recorded, verified image IDs, and the bridge's schema guard checks both databases before its first write. After the first update, `start-bridge`, `pair` and `run-mcp` refuse any pair other than the recorded one.

**`rollback`:** the same steps without a backup, only to the recorded previous pair (the account file must name it; it must be present locally and pass every image check including `MIN_REVISION`; the current bridge image needs a schema label and both must write the same schema, otherwise refused). Images and configuration only: never a database, media or marker restore, no generation reset, no un-retire, no quarantine release. A rollback across a schema change is impossible by design (S5); restoring older session data is a separate, explicit restore.

**Interrupted operations:** `updating`, `rollback_pending` (instance or deployment record) and `unknown` block `start-bridge`, `pair` and `run-mcp`; the instance states also block `backup` (a backup in the crash window below, instance still `active`, is read-only and allowed); `status` and `session --status` show the operation id. `update --resolve <operation-id>` compares the record with the containers and changes no container: no bridge container → the operation is finished; exactly the recorded old container, unchanged and stopped → it is withdrawn (nothing was replaced); anything else → refused, exit 4. A crash between the deployment record and the instance state leaves the record `updating` with an `active` instance; `--resolve` withdraws it only while the old container is unchanged. Manual recovery beyond that: inspect the containers (`podman ps -a`, `podman inspect`), never delete the record or the registry; restore them from your own copies if they are damaged. Exit codes: 0 done, 1 failed before any change, 2 invocation, 4 refused, 5 the operation stays unfinished.

**Log export (O4):** before a container is replaced, `<engine> logs --tail 50000` of exactly that container (≤ 32 MiB read) is reduced to the bridge's structured fields on a positive list — time, level, event and known names, counters, booleans, request ids and enumerated values with their expected types; a test binds the list to every key the bridge logs. Unknown fields, values of an unexpected type or character set (for example anything with `@`), unparsable and non-JSON lines are dropped and only counted; raw logs are never written. Output: `<config dir>/logs/<account>/<UTC>-<operation>-<container>.jsonl` (directories `0700`, file `0600`, created exclusively — never overwritten —, header with counts, ≤ 8 MiB, at most 500 per account, never deleted automatically). Measured on the real bridge's JSON log: 70 of 70 lines kept, no field dropped.

**Limits:** covers the wrapper and this engine only (direct engine commands can still replace or start containers); the start counter is seen only for 07.7d bridges; the proof binds the backup to what the registry observed, not to WhatsApp-side session state; a compromised host can forge proofs and records (they are not signed). Docker untested.

#### Token

One token file per account, created by the operator (`umask 077; openssl rand -hex 32 > <TOKEN_FILE>`); its directory must be `0700`, owned by the user and dedicated to it: not `/`, `HOME`, a parent of `HOME`, a general system directory, the repository, the deployment configuration or the container storage (so `init-account.sh` can never re-own an unrelated file of the user). It reaches the containers as `/run/secrets/bridge_token` (`WHATSAPP_BRIDGE_TOKEN_FILE`), never as a variable, label, argument or log line. The bridge's token-file checks are unchanged (regular file, no symlink, one hard link, ≤ 1024 bytes, owner = process UID, no group/other bits).

- The host file is provisioned for container UID/GID 10001 and mode `0400` through the actual mapping (init step below). **This alone gives the container its properties.**
- `SECRET_MOUNT=compose-secret` (default): a Compose file secret. Outside Swarm, Compose passes it as a read-only bind mount and ignores `uid`/`gid`/`mode` (it warns about them), so the Compose file sets none.
- `SECRET_MOUNT=bind`: `compose.secret-bind.yaml` replaces the secret by an explicit read-only bind mount of the same file (`!reset`, Compose ≥ 2.24.4).
- Measured with rootless Podman for both variants (bridge and MCP): `/run/secrets/bridge_token` is a regular file, `10001:10001`, `0400`, one hard link, mounted `ro`, not writable; accepted by the bridge's `healthcheck` (Go) and by the MCP server (Python). The Go and Python token-file checks are unchanged.

#### Token uniqueness

Every account of one deployment configuration directory needs its **own effective token** (stage 07.6a.1, finding F2). Different file paths are not enough: before 07.6a.1 only the `TOKEN_FILE` paths were compared, so two accounts whose files had the same content were accepted, and the holder of one account's token could use the other account's bridge. Now `deploy/token_check.py` (standard library only) reads the token files of **all** accounts in `<config dir>/accounts/` and compares their contents:

- **Effective token:** exactly what the bridge (`readTokenFile` + `validateToken`) and the MCP server (`read_token_file` + `validate_token`) use: the file content as ASCII with exactly one trailing LF removed; nothing else is changed (case is significant; CR, spaces or a second LF make the token invalid). `t` and `t\n` are the same token; `t` and `T` are not. A content the bridge would refuse is never compared as a valid token. A test compares the result with the MCP server's `config.py` for a set of contents.
- **Comparison:** HMAC-SHA256 under a random key of each run, compared in constant time, only in memory. Tokens and digests are never printed, logged, written to a file, passed as an argument or kept: there is no token database, no persistent fingerprint and no automatic token rotation. Messages name only account ids and a fixed reason, e.g. `TOKEN_FILE contains the same token as the token file of account account-b` or `accounts account-b and account-c use the same token`.
- **Safe reading:** the same rules as the bridge: every path component opened without following symlinks (a symlinked parent is refused), `lstat` before opening (FIFOs and devices are never opened), `O_NOFOLLOW|O_NONBLOCK`, the open descriptor must be the same file, regular file, one hard link, ≤ 1024 bytes, no group/other bits, owner = the operator (before `init-account.sh`) or container UID 10001 (after it). Nothing is changed (no owner, mode or content change).
- **Rootless Podman:** the provisioned files belong to the mapped UID 10001 and are not readable by the host user, so the files are read by `podman unshare /usr/bin/python3 -I -B deploy/token_check.py helper 0 10001 -- <paths>` (inside the user namespace the operator is UID 0, the container user 10001). It starts no container and needs no engine socket (measured with the socket inactive). The helper prints only a verdict — one status word per file and the index pairs with the same token — that `preflight.py` parses strictly; a failed helper, an unexpected answer or a failed UID mapping refuse the operation.
- **Docker:** no user namespace; the wrapper compares in its own process only files it may read (owner: the wrapper's UID or 10001). Provisioned files (`10001:10001`, `0400`) are readable only by UID 10001 (or root), so with more than one account the check — and thereby `validate`, `start-bridge`, `pair` and `run-mcp` — is refused unless the wrapper runs as UID 10001 (as `import-upload` requires). The daemon socket is never used to read files. **Untested** (stage 07.8). This is a **possible blocker for the Docker production release**: stage 07.8 must make the cross-account comparison work with several accounts under Docker Engine and the dedicated service user — not by `chmod 644` or other relaxed permissions, by sharing tokens with other users, by privileged helper containers, by uncontrolled daemon access, by persistent token fingerprints or by bypassing the owner check. Accounts with different `RUNTIME` values in one configuration directory are refused.

Where it runs: `init-account.sh --plan` and `init-account.sh` (before any step, again under the token lock right before the token file's owner is changed, and in the final check), `validate`, `start-bridge`, `pair` and `run-mcp` — always before anything is created or started. `stop-bridge` and `status` do not check tokens (a duplicate never blocks stopping a bridge or reading its state); `import-upload` and `config` do not either.

Which accounts count: every `*.conf` in the accounts directory, also stopped, unpaired and not yet initialised ones (their operator-owned token files are compared as well). A **missing** token file is skipped only for an account that was clearly never initialised (no backend network, no volume, no upload directory); for an initialised account it refuses. A token file that cannot be verified (unreadable, invalid, symlink, hard link, FIFO, wrong owner or mode, too large, replaced while read) refuses as well — also if it belongs to another account. A single account needs no comparison.

**Locks:** a short host-wide lock `<config dir>/run/_tokens.lock` is held only while the token files are read and compared and, during init, while the own token file's owner is changed; an operation waits up to 15 s for it, then refuses. Lock order: `_init.lock` → `<account>.lock` → `_tokens.lock`; nothing else is acquired while `_tokens.lock` is held; under it run only the `podman unshare` token helper and, for a missing token file, a read-only `volume ls` (during init also the owner change of the own token file) — never Compose, a container start or stop, a pairing, an MCP session or a container's runtime; it is closed before Compose starts and not inherited by it. Independent accounts are serialised only for the duration of one comparison (about 0.1–0.3 s). Initialisations remain one at a time (`_init.lock`, refused immediately when busy); two initialisations with the same token cannot both pass (measured).

**Limits:** the check covers only the accounts of the one configuration directory it reads — not other configuration directories, other hosts, containers started directly with the engine, or the `WHATSAPP_BRIDGE_TOKEN` variable outside the deployment. The wrapper never writes token contents; a token file changed externally after the check (e.g. between `validate` and `start-bridge`, or while a bridge runs) is detected only by the next checked operation; a running bridge keeps the token it read at its start. The lock does not protect against external writers. Python cannot wipe memory, so the tokens stay in the helper's memory until it exits.

#### Account initialisation

```bash
deploy/init-account.sh account-a --plan   # shows the steps, changes nothing
deploy/init-account.sh account-a          # explicit; never run automatically
```

All checks run first (account file, other accounts, networks, routes, mapping, upload path, token file, volumes); if any fails, nothing is changed. Only one initialisation runs at a time on the host (a second lock `<config dir>/run/_init.lock` besides the account lock), so two accounts cannot pass the network check concurrently and then create overlapping networks. Then, only for missing resources:

1. The backend network is created (internal, no DNS, the account's subnet, gateway = first host, `isolate=true`, labels `ch.klf.whatsapp-mcp.account`, `.network=backend`, `.managed-by=init-account`) and verified right after creation; a network with other properties is reported and left in place, and every later step and operation refuses it.
2. `UPLOAD_DIR` is created (`0700`) and handed to container UID/GID 10001.
3. The operator's token file (owned by the user, `0600`/`0400`, one link) is checked against the bridge's token rules (length, characters, placeholders, variety; the content is never printed) and against the tokens of all other accounts ([Token uniqueness](#token-uniqueness)), and set to container UID/GID 10001, mode `0400`.
4. Missing volumes are created with the labels `ch.klf.whatsapp-mcp.account`, `.volume`, `.managed-by=init-account`; each new mountpoint must be an empty directory of container root before it gets owner 10001 and mode `0700`.

Ownership changes run as `podman unshare /usr/bin/python3 -I -c …` on a descriptor opened with `O_NOFOLLOW` and only if device and inode still match the checked path; never recursively, never `chmod 777`, no `sudo`. Existing networks, volumes and directories are verified but **never changed, adopted, overwritten or removed** — a wrong owner on an existing resource is reported and must be fixed by hand. A run on an initialised account needs no steps. If a step fails, the completed steps are listed and left in place (no automatic cleanup).

**Docker (production):** `init-account.sh` changes nothing and prints the administrator steps instead (as root, separate from the non-root operation): create the labelled backend network (`docker network create --driver bridge --internal --subnet … --gateway …`; Docker has no `--disable-dns`, see [DNS isolation](#dns-isolation)) and the labelled volumes, `chown 10001:10001` and `chmod 0700` their new mountpoints, `install -d -o 10001 -g 10001 -m 0700 <UPLOAD_DIR>`, `chown 10001:10001` and `chmod 0400` the token file; then `compose.sh <account> validate`. A service user without root cannot `chown`; this procedure is documented only and not tested.

#### Wrapper operations

```bash
deploy/compose.sh account-a validate       # all preflight checks, changes nothing
deploy/compose.sh account-a pair           # interactive QR pairing (bridge stopped)
deploy/compose.sh account-a start-bridge   # create once, or start the stopped, unchanged container
deploy/compose.sh account-a status         # state, current health (running only), last recorded health
deploy/compose.sh account-a run-mcp        # MCP over stdio for one client
deploy/compose.sh account-a stop-bridge
deploy/compose.sh account-a config         # resolved configuration, allowlists redacted
deploy/compose.sh account-a import-upload ~/Dokumente/rechnung.pdf   # one file into the upload directory
deploy/compose.sh account-a backup --plan  # encrypted offline backup (see Backup); --include-downloads
deploy/compose.sh account-a restore --plan <backup-dir>     # see Restore
deploy/compose.sh account-a session --status                # see Session registry
deploy/compose.sh account-a update --plan                   # see Update and rollback
deploy/compose.sh account-a rollback --plan
```

Exactly these thirteen operations are accepted, with exactly two arguments (`import-upload`: exactly three; `backup`: up to two flags, `--plan` and `--include-downloads`; `restore`, `session`, `update` and `rollback`: only the fixed forms shown in [Restore](#restore), [Session registry](#session-registry) and [Update and rollback](#update-and-rollback); see [Upload import](#upload-import) and [Backup](#backup)), in the shell script and again in `preflight.py`; no Compose argument is passed through. There is no `down`, `rm`, `exec`, `build`, `pull`, `push`, prune or image cleanup. Every Compose call gets:

- the fixed files (`--file compose.yaml` [+ `compose.secret-bind.yaml`]), `--project-name wa-<account>`, `--env-file /dev/null` (a planted `.env` is never read);
- a clean environment: `PATH`, `HOME`, `LANG`, the validated `WA_*` values, `DOCKER_HOST` and an empty private `DOCKER_CONFIG` — no inherited `COMPOSE_*`, `DOCKER_CONTEXT`, `WHATSAPP_*` or other variables;
- `DOCKER_HOST`: rootless Podman → `unix://$XDG_RUNTIME_DIR/podman/podman.sock`, which must already be active (`systemctl --user start podman.socket`; the wrapper never starts, stops or enables it and never uses `/run/docker.sock`); Docker → only the configured `DOCKER_ENDPOINT`.
- `--no-build --pull never` (plus `pull_policy: never`) wherever containers are created. Images are checked first: both present locally, titles, `linux/amd64`, `build-kind` (`dev` only with `ALLOW_DEV_IMAGES=true`), same `revision`, `context-sha256` and `build-kind` for both, `policy-version` label = 2 (added by `build-images.sh`), the revision is a descendant of the minimum source state `4d4bf63` (`git merge-base --is-ancestor`; older, unrelated and unknown revisions deny) and, if configured, the pinned image IDs. Labels are not a cryptographic proof; pinned IDs or digests are the stronger binding for production.

**Minimum source state and rollbacks:** `4d4bf63` (stage 07.4f) is the first state with the terminal query, the session lock and `WHATSAPP_MAX_OPEN_FILES` in both applications. Images built from older states — including the 07.4e release images and every development build labelled with an older `HEAD` — stay in local storage (nothing is deleted or retagged) but are refused by every wrapper operation. A rollback through the wrapper can therefore only go to an image built from `4d4bf63` or later; going further back means an older checkout of the whole deployment (its own `compose.yaml` and `preflight.py`), which loses these protections and must never run on a session that a 07.4f bridge uses (the old bridge ignores the lock). The minimum only moves forward.

**Deployment revision and image revision are separate:** the wrapper (`compose.sh`, `preflight.py`, `compose.yaml`) runs directly from the checked-out repository, while the images carry the revision they were built from (`org.opencontainers.image.revision`). The build context excludes `deploy/`, `README.md` and `AGENTS.md`, so changes to the deployment or the documentation alone do not need new images. Stage 07.5d changed only those: its deployment revision runs with the release images built from `42eb13ba85b1` (stage 07.4h); `MIN_REVISION` stays `4d4bf63`.
- **Image identity:** labels and image ID come from the same `image inspect` answer; `start-bridge`, `pair` and `run-mcp` then give Compose the **verified image IDs** (`WA_BRIDGE_IMAGE=sha256:…`) instead of the tags, so a tag re-pointed after the check is never used (measured: with the tag moved to another image between check and start, the bridge started with the checked ID). An unexpected or missing ID refuses the start. `run-mcp` also requires the running bridge to use the verified bridge image ID; otherwise it refuses (`stop-bridge`, then `start-bridge`). Docker and Podman both accept an image ID as `image:`; with Docker this is *expected*, not tested. Pinned `*_IMAGE_ID`s in the account file remain recommended: they detect a re-pointed tag already at the check.

The Compose client is `WA_DEPLOY_COMPOSE_BIN` (default `~/.local/opt/docker-compose-v5.8.1/docker-compose`; must not be group/other writable; version ≥ 2.24.4). `WA_DEPLOY_<TOOL>_CLI` can point to other `podman`/`docker`/`ip`/`git` programs; these variables exist for tests and are not a security boundary.

**Lifecycle:** `start-bridge`, `stop-bridge` and `pair` take a per-account lock (`flock` in `<config dir>/run/`), which Compose inherits and holds until it ends — for `pair` the whole interactive session. `start-bridge` refuses while any other container of the engine (any project, found via `ps --filter volume=wa-<account>-session`) may hold the session volume; `pair` refuses while any container may hold it, and needs a terminal. A container **may hold the session** unless it is `dead`, or `exited`/`stopped` **and** cannot be restarted automatically:
- Podman reports a container with a restart policy as `exited`, `stopped`, `initialized` or `running` between restarts and never as `restarting` (measured), so `exited` alone proves nothing. The container is inspected: it counts as free only with restart policy `no` (or none), or, with `on-failure`/`unless-stopped`, after an explicit stop (Podman `State.StoppedByUser=true`, set by `podman stop` and by `compose.sh … stop-bridge`; Docker: `State.Restarting=false`).
- `always` always counts: Docker restarts it with the daemon and `podman-restart.service` at boot, even after an explicit stop.
- Every other or unknown state (`running`, `created`, `paused`, `restarting`, `initialized`, `stopping`, …), a failed inspect and missing or unexpected fields count (fail closed).
- Regular flow: `compose.sh <account> stop-bridge`, then `pair` — allowed (measured). A container that blocks the session by mistake (for example one with `always`) has to be removed by an administrator; the wrapper never removes containers. **The lock and these checks only cover operations through the wrapper and the same engine**: a user with direct engine access can still start a second container on the same session, and a start racing a restart of the engine is not excluded. Since 07.4f the bridge also holds its own session lock ([Session lock](#session-lock)), which a second bridge process on the same session cannot take.

**Session registry (since 07.7c):** `start-bridge`, `pair` and `run-mcp` additionally require an `active`, registered session instance on the account's current volumes with a matching marker (`pair` alone also accepts an empty, unregistered session volume for a new pairing); quarantined, retired, unfinished, unknown and unregistered sessions are refused before anything is started ([Session registry](#session-registry)). `start-bridge` and `pair` raise the instance's generation first. Since 07.7d they, and `run-mcp`, also refuse while an update or rollback of the account is not finished, and use only the image pair of the last update or rollback (changing the account file alone is never an update; before an account's first update any verified pair is used).

**Bridge start (stage 07.5d): `start-bridge` never stops, replaces or recreates a container.** Under the account lock, after all checks above, it looks at every container of the project or with the account label (both labels must agree, a bridge needs consistent service, role and one-off labels; anything unclear denies):
- **no bridge container:** `compose up --detach --no-build --pull never --no-deps --no-recreate bridge` creates and starts exactly one;
- **running** (healthy, unhealthy or starting): refused (exit 1), no Compose call; container ID, process, `StartedAt`, restart count and logs stay as they are (measured). To restart: `stop-bridge`, then `start-bridge`;
- **exited/stopped and not restartable by the engine** (see above; otherwise refused with "run stop-bridge first"): its security-relevant configuration is compared with the bridge service as Compose resolves it now with the verified image ID — image ID, labels (account, role), user, the complete environment — exactly the image's variables overridden by the service's (bind address, send and chat policy, monitor write, paths, limits), no other variable; `HOME`, `HOSTNAME` and `container` are skipped only when neither the image nor the service sets them (the engine adds them itself; their values are then not compared), a value set in the image or the service is compared like any other —, entrypoint and command, stop signal and stop grace period, health check, read-only root, not privileged, no added capabilities, all default capabilities dropped, `no-new-privileges`, init, PIDs/memory/CPU limits, restart policy, no published ports, network mode, PID/IPC/UTS/user namespace not shared with the host, no devices, log driver, tmpfs mounts and options, exactly the expected mounts (the three account volumes, upload directory, read-only token) and exactly the backend and egress networks. Equal: `compose start bridge` starts **this** container (same ID, earlier logs kept; measured). Different, or not comparable: refused — "an explicit update is required" ([Update and rollback](#update-and-rollback)); nothing is started, changed or removed;
- **any other state** (`created`, `restarting`, `paused`, `stopping`, `removing`, `dead`, unknown), more than one bridge container, a failed inventory or inspect, or a state change between the checks: refused.

What the comparison can and cannot see (rootless Podman 4.9.3, measured on stopped synthetic containers with `podman inspect`, `podman ps`, `podman kube generate` and the container's OCI `config.json`; read-only):

| Property | Verified by the wrapper | Notes |
|---|---|---|
| Stop grace period, stop signal | **yes** (`Config.StopTimeout`, `Config.StopSignal`) | |
| Static backend IP | **no** | not reported for a stopped container (`IPAMConfig` empty, `IPAddress` empty; only in Podman's internal database, which the wrapper does not read). Enforced by the process instead: the bridge binds its REST listener to `WHATSAPP_BRIDGE_HOST` (compared) **before** it connects to WhatsApp and exits with code 1 if the address is not on one of its interfaces. The bind address alone does not prove the network configuration: the networks themselves are compared by name and checked by the preflight (labels, subnet, gateway, internal, IPv6 off, DNS off), the attachment address is not. |
| IPv6 sysctls | **no** under Podman (`HostConfig.Sysctls` is empty) | Docker reports them and they are then compared. Podman writes them into the OCI `config.json` of the last start (measured: both `disable_ipv6` = 1), an engine-internal file the wrapper does not use. Independently, every account network has IPv6 disabled (preflight). |
| Ulimits (`nofile`) | **no**; Podman's values are those it applies, not the Compose ones | rootless Podman drops the Compose `ulimits` (known finding, measured 1048576). Enforced by the process instead: bridge, health check and MCP server lower `RLIMIT_NOFILE` to `WHATSAPP_MAX_OPEN_FILES` (compared as environment). |

Health-check options other than the command (interval, timeout, retries) and fields outside the resolved bridge service are not compared. `--no-recreate` is an additional layer for a container that appears between the check and Compose; it is not relied on alone. All of this covers the wrapper only: direct engine commands can still stop, recreate or start containers, or change a container between the check and `compose start`.

*Finding F1 (stage 07.5) and its cause:* before 07.5d every `start-bridge` let Compose recreate the bridge container — also a running one (stopped by SIGTERM, replaced, new WhatsApp login, old logs lost) and a stopped, unchanged one. Cause (proven with a synthetic account and a socket proxy in front of the Podman API): Compose v5.8.1 recreates a container whose network IDs differ from the networks' IDs (`hasNetworkMismatch`), and rootless Podman 4.9's Docker-compatible container list reports the network **name** as `NetworkID`. With only that field corrected by the proxy, Compose started the existing container instead (twice reproduced); the image passed as ID was not the cause. The configuration hash matched in every case.

**`status`:** one line per container of the project: service, state, `health=` the current health-check result (only while the container runs; for the bridge this is the readiness snapshot of `whatsapp-client healthcheck`), `last-health=` the value the engine recorded last (only for a container that does not run; it is history, not the current state). `status` reads only the engine (`ps`, `inspect`): no database, no WhatsApp, no health check run, no lock.

**Pairing (`bridge-pair`):** egress only, `tty` and `stdin_open`, logging driver `none` (the QR code is never logged), `restart: "no"`, no health check, send and chat sync `none`, REST API on the container's loopback, the same three volumes and upload directory as the bridge, no MCP tools. Run it only after `init-account.sh`; end it with Ctrl+C once the device is linked (the bridge disconnects without logging out).

**Bridge:** health check as in the image (interval 30 s, timeout 5 s, 3 retries, start period 90 s), `stop_grace_period: 30s` (≥ the bridge's 15 s drain), `restart: unless-stopped`. An unhealthy state does not trigger a restart (measured with Podman: `unhealthy` with `unless-stopped`, no restart); only an exit of the bridge does. An unpaired bridge without terminal exits at start (`pairing_requires_terminal`, no WhatsApp connection) and is then restarted repeatedly by this policy — pair first.

**MCP server (`mcp`):** `compose run --rm --no-deps --no-TTY --pull never mcp`, i.e. one one-off container per client with stdin open, removed after it ends; `init: true`, `restart: "no"`, `stop_grace_period: 15s`, no sleep process. The service has no `depends_on`: with it, `compose run` without `--no-deps` would start the bridge, possibly an unpaired one. Instead `run-mcp` first requires exactly one running bridge container of the project whose health status is `healthy`, and never starts it. All wrapper diagnostics go to stderr; stdout belongs to the MCP protocol. Measured behind `compose run` with Podman: EOF, `SIGTERM`/`SIGINT` (to Compose and to the container) end with exit 0; a send hanging past the grace period ends with exit 3 and "delivery status unknown", exactly one POST, no retry; ffmpeg and the regex worker work under the `noexec` tmpfs and are gone after the end; no one-off container remains.

**Hardening (all three services):** `user: "10001:10001"`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `init: true`, not privileged, no added capabilities, devices or engine socket, IPv6 disabled by sysctl. Measured with Podman: UID/GID 10001, all capability sets empty, `NoNewPrivs=1`, seccomp active, `podman-init` as PID 1, root filesystem read-only.

**Writable filesystems (measured with Podman):**

| Path | Size | Options | Writable for 10001 |
|---|---|---|---|
| `/tmp` | bridge 16 MiB, MCP 64 MiB | `nodev,nosuid,noexec` | yes (ffmpeg and the regex worker need no exec there) |
| `/run` | 1 MiB | `nodev,nosuid,noexec`, root `0755` | no; `/run/secrets/bridge_token` is mounted on top |
| `/var/tmp` | 1 MiB | `nodev,nosuid,noexec`, root `0755` | no |
| `/dev/shm` | 64 MB (engine default) | `nodev,nosuid,noexec` | yes; charged to the container's memory limit, not used by the applications |

Rootless Podman adds writable, unbounded `/run` and `/var/tmp` tmpfs mounts (without `noexec`) to every read-only container; the explicit entries replace them. Neither application writes there.

**Resource limits:** bridge 384 MiB RAM (no swap), 1 CPU, 128 PIDs; MCP 512 MiB, 1 CPU, 64 PIDs — measured in the containers' cgroups.

**File descriptors (target 1024 for bridge and MCP):** `ulimits.nofile` is applied by Docker (*expected*, untested). **Rootless Podman 4.9 drops every ulimit of a container created through the Docker-compatible API** (the handler copies `HostConfig.Ulimits` only when not rootless). Without further measures the processes would inherit the user's limit (measured before 07.4f: 1048576/1048576). Since 07.4f the bridge and the MCP server lower the limit themselves ([File descriptor limit](#file-descriptor-limit), account setting `MAX_OPEN_FILES`, default 1024, passed as `WHATSAPP_MAX_OPEN_FILES` to every service); measured under rootless Podman: 1024/1024 in the bridge, the MCP server, the regex worker and ffmpeg. `podman-init` (PID 1 of the container, not our code) keeps 1048576. `ulimits` stays in the Compose file for Docker.

**Logs:** `json-file` with `max-size: 10m`, `max-file: 3`. Docker keeps up to 3 rotated files (*expected*). Podman (conmon) applies `max-size` and ignores `max-file`: when the log reaches 10 MB it is truncated and starts again, older lines are lost (measured: 25 MiB of output left a 3 MB log). Growth is bounded either way, but the Podman behaviour is a size limit, not a Docker-compatible rotation (no archived files). Pairing uses the `none` driver (the QR code is never logged).

**Limits:** the wrapper is no protection against anyone with access to the container engine, the `docker` group or the rootless Podman user — they can start, change or remove anything, including other accounts. The internal HTTP between MCP server and bridge is unencrypted (see above). Two accounts' backend networks are isolated from each other with Podman (measured in both directions); the backend uses Podman's `isolate=true` option (Docker isolates bridge networks by default). A cross-account token is refused with 401; two accounts with the same token are refused by the wrapper ([Token uniqueness](#token-uniqueness)).

### Windows Compatibility

If you're running this project on Windows, be aware that `go-sqlite3` requires **CGO to be enabled** in order to compile and work properly. By default, **CGO is disabled on Windows**, so you need to explicitly enable it and have a C compiler installed.

#### Steps to get it working:

1. **Install a C compiler**  
   We recommend using [MSYS2](https://www.msys2.org/) to install a C compiler for Windows. After installing MSYS2, make sure to add the `ucrt64\bin` folder to your `PATH`.  
   → A step-by-step guide is available [here](https://code.visualstudio.com/docs/cpp/config-mingw).

2. **Enable CGO and run the app**

   ```bash
   cd whatsapp-bridge
   go env -w CGO_ENABLED=1
   go run .
   ```

Without this setup, you'll likely run into errors like:

> `Binary was compiled with 'CGO_ENABLED=0', go-sqlite3 requires cgo to work.`

## Architecture Overview

This application consists of two main components:

1. **Go WhatsApp Bridge** (`whatsapp-bridge/`): A Go application that connects to WhatsApp's web API, handles authentication via QR code, and stores message history in SQLite. It serves as the bridge between WhatsApp and the MCP server.

2. **Python MCP Server** (`whatsapp-mcp-server/`): A Python server implementing the Model Context Protocol (MCP), which provides standardized tools for Claude to interact with WhatsApp data and send/receive messages.

### Data Storage

- Messages permitted by the [chat storage policy](#chat-storage-policy) are stored in a SQLite database within the store directory (default `whatsapp-bridge/store/`); downloaded media goes to the separate download directory (see [Runtime directories and file security](#runtime-directories-and-file-security))
- The database maintains tables for chats and messages
- Messages are indexed for efficient searching and retrieval

## Usage

Once connected, you can interact with your WhatsApp contacts through Claude, leveraging Claude's AI capabilities in your WhatsApp conversations.

### MCP Tools

Tools are grouped and **none is enabled by default**. Enable groups explicitly (opt-in) with `WHATSAPP_MCP_TOOL_GROUPS`, e.g. `read` or `read,send`. Disabled tools do not appear in `tools/list` and cannot be called. The groups are fixed when the server starts.

| Group | Tools | Notes |
|---|---|---|
| `read` | `search_contacts`, `list_messages`, `list_chats`, `get_chat`, `get_direct_chat_by_contact`, `get_contact_chats`, `get_last_interaction`, `get_message_context`, `wait_for_message` | Read `messages.db` read-only, filtered by the chat storage policy. |
| `send` | `send_message`, `send_file`, `send_audio_message` | Only registered if the bridge reports `WHATSAPP_SEND_MODE` `allowlist` or `all`; the bridge checks every recipient. See [Send policy](#send-policy). |
| `media` | `download_media` | Only for chats permitted by the storage policy. |
| `admin` | `monitor_chat`, `unmonitor_chat`, `list_monitored_chats` | Writes additionally require `WHATSAPP_BRIDGE_ALLOW_MONITOR_WRITE=true` on the bridge. |

Tool reference:

- **search_contacts**: Search for contacts by name or phone number
- **list_messages**: Retrieve messages with optional filters and context
- **list_chats**: List available chats with metadata
- **get_chat**: Get information about a specific chat
- **get_direct_chat_by_contact**: Find a direct chat with a specific contact
- **get_contact_chats**: List all chats involving a specific contact
- **get_last_interaction**: Get the most recent message with a contact
- **get_message_context**: Retrieve context around a specific message
- **send_message**: Send a WhatsApp message to a specified phone number or group JID
- **send_file**: Send a file (image, video, raw audio, document) to a specified recipient
- **send_audio_message**: Send an audio file as a WhatsApp voice message (requires the file to be an .ogg opus file or ffmpeg must be installed)
- **download_media**: Download media from a WhatsApp message and get the local file path
- **monitor_chat**: Add a chat from the static allowlist to the dynamic monitoring list
- **unmonitor_chat**: Remove a chat from the dynamic monitoring list
- **list_monitored_chats**: Show the storage policy summary and the dynamic monitoring list
- **wait_for_message**: Block until a new message matching the given filters arrives, or time out

## Chat storage policy

The bridge stores messages in `messages.db` only as allowed by `WHATSAPP_CHAT_SYNC_MODE`. The MCP server applies the **same** policy when reading, so data that is not permitted is invisible to the read tools even if it is already in the database.

**Both processes must use identical policy variables.** Before every call of a `read` or `media` tool, the MCP server fetches `GET /api/policy` from the bridge (authenticated, read-only; returns the policy version, sync mode, monitor-write flag and a SHA-256 fingerprint of the sorted static allowlist — no JIDs). The call is refused if the mode, the allowlist, the monitor-write flag or the policy version differ, or if the bridge is unreachable, rejects the token or answers invalidly. An unverifiable policy is never treated as permission. `wait_for_message` re-verifies the policy every 5 seconds and right before it returns a message, and re-reads the dynamic list on every poll. The fingerprint only detects differences; it is not an anonymisation and is never logged.

Read access is enforced in three layers inside the MCP server: the policy check above, read-only `messages.db` access through filtered SQLite views, and an SQLite authorizer that rejects direct reads of the underlying tables, `ATTACH`, `PRAGMA`, schema changes and writes. All SQL access goes through `whatsapp-mcp-server/privacy.py`.

| Mode | Stored by the bridge (live messages, own outgoing messages, history sync, chat metadata) | Visible to read tools / `download_media` |
|---|---|---|
| `none` (default) | nothing | nothing |
| `allowlist` | chats in `WHATSAPP_CHAT_ALLOWLIST` (∩ dynamic list, see below) | same set |
| `all` | every chat WhatsApp delivers — opt-in only, a privacy notice is logged at startup | everything in the database |

Allowlist rules:
- Entries are full, canonical chat JIDs: `<number>@s.whatsapp.net`, `<lid>@lid`, `<id>@g.us`, `<id>@newsletter`. No wildcards; invalid entries stop the bridge and the MCP server at startup.
- A phone-number JID and the LID of the same person are **different** identities; list both if WhatsApp uses both for a chat. Allowing a person does not allow groups they are in.
- An empty list, a database error or an unknown/invalid chat JID means: not stored, not readable. There is no fallback to `all`.

Static vs. dynamic entries (`monitored_jids` table, `/api/monitor`, admin tools):
- `WHATSAPP_BRIDGE_ALLOW_MONITOR_WRITE=false` (default): only the static list counts. Existing rows in `monitored_jids` (e.g. from older versions) are ignored. POST/DELETE return `403`.
- `WHATSAPP_BRIDGE_ALLOW_MONITOR_WRITE=true`: effective set = static list **∩** dynamic entries. Only chats from the static list can be added (`403` otherwise). Removing the last entry stores nothing — never everything.
- Neither the REST API nor MCP tools can change the sync mode, the static list or the write flag.

Storing vs. sending: the storage policy is **not** a recipient allowlist, and the [send policy](#send-policy) does not permit storing or reading. The two lists are configured and checked independently. Sending never changes the storage policy and does not make a chat readable.

Existing databases: rows stored under an earlier, more permissive configuration are not deleted, but they are hidden from all read tools and from `download_media` while they are outside the policy. Python opens `messages.db` read-only. **Upgrading changes the default behaviour**: without configuration nothing is stored and no tools are available.

What the policy does *not* do — three different things must be distinguished:

1. **Protocol-level delivery** (not controlled): WhatsApp delivers all messages and the history sync to the linked device. whatsmeow downloads and decrypts the history sync in memory; the history-sync settings (`DeviceProps.HistorySyncConfig`, `ManualHistorySyncDownload`) are deliberately left unchanged for compatibility.
2. **Technically required session data** (not controlled): whatsmeow keeps keys, contacts/push names, LID mappings and similar data in `whatsapp.db`. This is required for the session to work.
3. **Optional storage in `messages.db`** (controlled by this policy): message contents, chat names and media metadata.

Example (opt-in, synthetic JIDs):

```bash
export WHATSAPP_CHAT_SYNC_MODE=allowlist
export WHATSAPP_CHAT_ALLOWLIST=10000000001@s.whatsapp.net,120000000000000001@g.us
export WHATSAPP_MCP_TOOL_GROUPS=read        # opt-in; add ",send" to allow sending
```

With `WHATSAPP_BRIDGE_ALLOW_MONITOR_WRITE=true`, a test suite can narrow the stored chats via REST:

```bash
AUTH="Authorization: Bearer $WHATSAPP_BRIDGE_TOKEN"
curl -H "$AUTH" 127.0.0.1:8080/api/monitor                                   # policy summary
curl -H "$AUTH" -X POST 127.0.0.1:8080/api/monitor -d '{"jid": "10000000001@s.whatsapp.net", "label": "test bot"}'
curl -H "$AUTH" -X DELETE '127.0.0.1:8080/api/monitor?jid=10000000001@s.whatsapp.net'
```

### E2E testing

A typical E2E assertion combines `send_message` with `wait_for_message` (groups `read,send`, the test chat in the allowlist):

1. `send_message` to your system under test
2. `wait_for_message(chat_jid=..., content_pattern="expected reply", timeout_seconds=30)`
3. The tool returns the matching message, or a timeout error

Notes:
- `wait_for_message` only matches permitted messages that arrive *after* the call starts (it uses the database rowid as a baseline, so timestamp formats and timezones don't matter). The maximum wait is 120 seconds; see [`wait_for_message` limits](#wait_for_message-limits).
- *Caution:* automating a personal WhatsApp account is against WhatsApp's Terms of Service and bot-like traffic patterns can get a number banned. Use a dedicated test number and keep message volume low.

### Media Handling Features

The MCP server supports both sending and receiving various media types:

#### Media Sending

You can send various media types to your WhatsApp contacts:

- **Images, Videos, Documents**: Use the `send_file` tool to share any supported media type.
- **Voice Messages**: Use the `send_audio_message` tool to send audio files as playable WhatsApp voice messages.
  - For optimal compatibility, audio files should be in `.ogg` Opus format.
  - With FFmpeg installed, the system will automatically convert other audio formats (MP3, WAV, etc.) to the required format.
  - Without FFmpeg, you can still send raw audio files using the `send_file` tool, but they won't appear as playable voice messages.

#### Media Downloading

By default, just the metadata of the media is stored in the local database. The message will indicate that media was sent. To access this media you need to use the download_media tool which takes the `message_id` and `chat_jid` (which are shown when printing messages containing the meda), this downloads the media into the download directory and then returns the file path which can be then opened or passed to another tool. Files to *send* must be placed in the upload directory (`WHATSAPP_MEDIA_UPLOAD_DIR`); downloaded files are not sendable unless you copy them there.

## Send policy

The bridge decides for **every** `POST /api/send`, whichever client calls it (MCP server, another MCP client, `curl`), whether a message may be sent. Deny by default: without configuration nothing is sent.

| `WHATSAPP_SEND_MODE` | Sending | `WHATSAPP_SEND_ALLOWLIST` |
|---|---|---|
| `none` (default) | nothing | must be empty |
| `allowlist` | only to listed recipients; an **empty list allows nobody** | recipients, comma-separated |
| `all` | to every valid recipient — every holder of the bridge token can send in your name. Only allowed with a loopback `WHATSAPP_BRIDGE_HOST`; a warning is logged at startup. | must be empty |

A non-empty list with `none` or `all` is rejected at startup instead of being silently ignored. Invalid entries stop the bridge before the session is opened; the error names the entry position (`entry #2`), never the value.

**Recipients.** The same function normalizes the list entries and every request:

| Form | Example (synthetic) | Canonical |
|---|---|---|
| International phone number, optional leading `+` | `10000000001`, `+10000000001` | `10000000001@s.whatsapp.net` |
| Phone number JID | `10000000001@s.whatsapp.net` | unchanged |
| LID | `100000000000001@lid` | unchanged |
| Group | `120000000000000001@g.us` | unchanged |

- Phone numbers are strings of 7–15 digits that start with the country code. A leading `+` is removed; nothing else is rewritten. Numbers starting with `0` (local numbers or the `00` prefix) are rejected; no country code is ever added.
- Rejected: whitespace and control characters, wildcards, device JIDs (`…:1@s.whatsapp.net`), non-canonical JIDs, `@broadcast`, `status@broadcast`, `@newsletter` and every other server.
- A phone number, the LID of the same person and a group are **different recipients**. Listing a person does not allow sending to groups they are in; a group must be listed itself. The bridge never resolves phone numbers to LIDs for this decision.
- Duplicates (e.g. `+10000000001` and `10000000001@s.whatsapp.net`) are merged.

**Order in the bridge:** authentication → bounded body decoding → syntax checks → recipient normalization → send policy → media slot, reading the upload file, media upload, `SendMessage`. A refused request never opens a file, never uploads and never reaches WhatsApp. `reply_id` and `context_id` cannot change the recipient that is checked. WhatsApp protocol traffic (receipts, key exchange, keepalive) is not application sending and is not affected; `none` does not prevent connecting.

**Responses of `/api/send`:**

| HTTP | `status` | `error` | Meaning |
|---|---|---|---|
| 200 | `sent` | – | handed to WhatsApp |
| 400 | `failed` | `invalid_recipient` | recipient not valid; not sent |
| 403 | `denied` | `send_disabled` / `recipient_not_allowed` | refused by the send policy; **definitely not sent** |
| 500 | `failed` | – | definitely not sent (e.g. not connected) |
| 504 | `unknown` | – | may have been delivered; do not resend |

Refusals are logged as `send_denied reason=<category>` without recipient, text or path. Nothing is retried.

**MCP server.** The `send` tools are registered only if, at startup, `GET /api/policy` reports policy version 2 and `send_mode` `allowlist` or `all`. With `none`, an unreachable bridge or an invalid answer the server starts without send tools (`send_tools_disabled`); start the bridge first, then (re)connect the MCP server. Before `send_file` and `send_audio_message` open, validate or convert (ffmpeg) a local file, they ask `POST /api/send/check` (same normalization and decision, no side effects); a refusal or a failed check means *not sent*. This pre-check only avoids local work — the bridge's check on `/api/send` is the one that counts.

**Client-side approval prompts are not a security boundary.** An MCP client's "ask before running this tool" setting is decided by the client: OpenCode, for example, accepts every request automatically with `session.permissions: "autoaccept"`. Restrict recipients in the bridge; use client permissions only as an additional `deny`.

**Policy version 2.** `GET /api/policy` now also returns `send_mode` and `send_allowlist_fingerprint` (`sha256:` over `whatsapp-mcp/send-allowlist/v1\n` and the sorted canonical recipients; a different domain than the chat allowlist fingerprint; not logged). Bridge and MCP server must be updated together; mixed versions are not supported:

| Bridge | MCP server | Behaviour |
|---|---|---|
| new | old | Read tools refused (unknown policy version). The old server still offers all send tools and runs ffmpeg locally before the bridge answers; the bridge refuses the send itself (`403`). |
| old | new | Read tools refused, no send tools offered. **The old bridge does not know the send policy**: it ignores `WHATSAPP_SEND_MODE`/`WHATSAPP_SEND_ALLOWLIST` and sends to any recipient for every token holder (curl, other clients). |

**Never keep running a bridge built before the send policy.** Only the bridge enforces it; a new MCP server cannot protect an old bridge.

**Upgrading.** Existing installations send **nothing** after the update until `WHATSAPP_SEND_MODE` is set. `/api/send` answers recipients in the old, lenient formats (e.g. a JID with a device suffix) with `400 invalid_recipient`, and its success message no longer echoes the recipient.

Examples (synthetic):

```bash
# Read-only installation: no sending at all (defaults)
export WHATSAPP_SEND_MODE=none
export WHATSAPP_MCP_TOOL_GROUPS=read

# Sending to two explicitly allowed test recipients, no reading
export WHATSAPP_SEND_MODE=allowlist
export WHATSAPP_SEND_ALLOWLIST=10000000001,120000000000000001@g.us
export WHATSAPP_MCP_TOOL_GROUPS=send
```

## Logging, timeouts and operation

### Logging

Both components log **only to stderr**, one event per line, with an ISO-8601 timestamp in `WHATSAPP_LOG_TIMEZONE` (default Europe/Zurich; the bridge embeds the time zone data, the MCP server falls back to UTC with a `log_timezone_fallback` warning if the system has no tzdata), the level, the component (`bridge` or `mcp-server`) and a stable `event` name. stdout is reserved: for the MCP server it carries the stdio protocol (a test verifies that even with `DEBUG` only JSON-RPC appears there), for the bridge only the interactive QR code.

Privacy rules — on **no** level do logs contain message contents, phone numbers, contact or group names, chat JIDs, message IDs, session or key material, tokens or `Authorization` headers, request/response bodies, file names or paths, allowlist contents, policy fingerprints or QR data. Logs contain event names, counters, status codes, durations, byte counts, error *categories* (`timeout`, `canceled`, `not_connected`, `database_error`, …) and random request IDs. Exception texts, SQL errors and ffmpeg output are never logged (only the exception type). Values are escaped, so control characters cannot forge log lines. Tool *results* still contain the data the tool is authorised to return; that data is not logged in addition.

Synthetic examples:

```text
time=2026-12-07T14:05:12.345+01:00 level=INFO component=bridge event=rest_request request_id=4f1c0d6e9a2b4c8d9e0f1a2b3c4d5e6f method=POST route=send status=200 duration_ms=812 auth_failed=false
time=2026-12-07T14:05:13.001+01:00 level=WARN component=bridge event=rest_request request_id=0a1b2c3d4e5f60718293a4b5c6d7e8f9 method=GET route=unknown status=401 duration_ms=0 auth_failed=true
```

```json
{"time":"2026-12-07T14:05:12.350+01:00","level":"INFO","component":"mcp-server","event":"bridge_request","request_id":"4f1c0d6e9a2b4c8d9e0f1a2b3c4d5e6f","method":"POST","route":"send","status":200,"duration_ms":815}
{"time":"2026-12-07T14:06:00.120+01:00","level":"INFO","component":"bridge","event":"history_sync_complete","stored_messages":12,"failed_messages":0,"skipped_conversations":40}
```

**whatsmeow logs:** whatsmeow writes JIDs, message IDs, contact data and complete protocol nodes (on `DEBUG` the entire send/receive traffic) into its log arguments. The bridge therefore never logs library text: neither the arguments nor the format strings. A fixed list of diagnostically relevant library messages is mapped to own events (e.g. `whatsmeow_client_outdated`, `whatsmeow_temporary_ban`, `whatsmeow_session_invalidated`, `whatsmeow_stream_error`, `whatsmeow_keepalive_timeout`, `whatsmeow_decrypt_failed`); every other library message becomes `library_log` with only module and level. A test verifies that each mapped message still exists after a whatsmeow update. The MCP SDK's own log records are reduced to `library_log` with the logger name (and exception type) in the same way.

**Request IDs:** the bridge generates a new random 128-bit request ID (32 hex characters, `crypto/rand`) for **every** request — including rejected ones (`401`) — returns it in the `X-Request-ID` response header and logs it with method, registered route name, status and duration (never the URL, query or body). Incoming `X-Request-ID` headers are ignored, so a caller cannot inject text (e.g. names or phone numbers) into the logs. The MCP server sends no request ID; it logs the ID returned by the bridge (only if it has the bridge's format) for correlation. Failed authentication is logged as `status=401 auth_failed=true` without any token data.

### Timeouts

| Operation | Limit | Where |
|---|---|---|
| Bridge HTTP: request headers / body / idle | 10 s / 30 s / 60 s | `http.Server` |
| Bridge HTTP: write | 5 min 30 s | longer than the slowest handler deadline |
| Send text / interactive reply | 60 s (context deadline) | bridge handler |
| Send media incl. upload, download media | 5 min (context deadline) | bridge handler |
| Group name lookup / contact lookup | 15 s / 5 s | bridge event handling |
| Single SQLite statement (bridge) | 10 s, lock wait 5 s | `…Context` calls, `_busy_timeout` |
| Waiting for the confirmed WhatsApp login at start | 60 s | bridge start |
| QR pairing | 3 min | bridge start |
| Graceful shutdown | 15 s, then running operations are cancelled | bridge |
| `whatsapp-client healthcheck` | 3 s in total | health check command |
| MCP → bridge, text/monitor | connect 5 s, read 75 s, **total 80 s** | `bridge_client.py` |
| MCP → bridge, media | connect 5 s, read 320 s, **total 330 s** | `bridge_client.py` |
| MCP → bridge, policy check | connect 2 s, read 5 s, **total 8 s** | `bridge_client.py` |
| `wait_for_message` | 0 < timeout ≤ **120 s**; policy re-check every 5 s; poll every 0.5 s | MCP server |
| `content_pattern` evaluation | 1 s per message (worker process is killed) | MCP server |
| ffmpeg conversion | 120 s | MCP server |
| MCP server shutdown: running tool call | 7 s grace, then answered as interrupted and forced exit (code 3) | `lifecycle.py` |
| MCP server shutdown: writing remaining answers / reaping children (forced path) | 1 s / 1 s | `lifecycle.py` |

Bridge deadlines are context deadlines: they cancel the running whatsmeow or SQLite operation, not only the HTTP response, and a disconnecting client cancels them too. The deadline of whatsmeow's *connection* context also controls the lifetime of the connection, so only the *wait* for the initial connection is bounded.

A `requests` read timeout only limits each single wait for data — a response that trickles in slowly would never trigger it. The MCP server therefore reads bridge responses incrementally against a **total** deadline and a 1 MiB size limit.

### Unclear message delivery

Once the bridge has handed a message to WhatsApp, a timeout or cancellation does not mean the message was not delivered. `/api/send` returns `status` `sent` (200), `failed` (500, e.g. not connected, upload failed, rejected by the server), `denied` (403, refused by the [send policy](#send-policy), definitely not sent) or **`unknown` (504)**. The MCP tools report *"Delivery status unknown … may have been delivered. Do not resend automatically"* for `unknown`, for a read/total timeout and for a connection that broke after the request was sent; only a failed connection attempt is reported as *not sent*. **Nothing is ever retried automatically** — neither by the bridge nor by the MCP server, not after a timeout, a shutdown or a restart (the MCP server keeps no queue of messages).

Shutdown of the MCP server while a send tool runs (see [MCP server shutdown](#mcp-server-shutdown)):

| Phase when the shutdown begins | Result |
|---|---|
| call not started yet (waiting, or arriving later) | *"Not sent … the call was not executed"* — definitely not sent |
| started, message not yet handed to the bridge (pre-check, file checks, ffmpeg) | ffmpeg is killed; `POST /api/send` is no longer made — *"Not sent …"* |
| `POST /api/send` under way, bridge answers within the grace period | the bridge's answer (`sent`, `failed`, `denied`, `unknown`) is returned as usual |
| `POST /api/send` under way, no answer within the grace period | *"Delivery status unknown: the MCP server stopped before the bridge answered …"*, then forced exit |

Ending the MCP call does not cancel anything by itself: the bridge carries on until its own deadline or until the HTTP connection closes. The bridge derives the send deadline from the request, so a closed connection cancels the WhatsApp operation at whatever point it has reached — the message may or may not have gone out; the outcome is unknown. A call cancelled by the client (`notifications/cancelled`) is answered by the SDK with *"Request cancelled"*; the tool thread is not stopped, so a send may still be delivered. Neither case is checked or repeated through additional WhatsApp calls.

### `wait_for_message` limits

`timeout_seconds` must be a number with 0 < value ≤ 120; other values (negative, zero, NaN, infinity, booleans, strings) are rejected before any bridge or database access. The wait is measured with a monotonic clock and includes the policy checks. While waiting the tool occupies the MCP server's single tool slot (tool calls run one at a time), which is why the maximum is limited. On a server shutdown the wait ends at the next poll (at most 0.5 s, plus a running policy check or regex evaluation) with *"Stopped waiting: the MCP server is shutting down"*; the regex worker is killed.

`content_pattern` (≤ 200 characters) is evaluated case-insensitively in a separate Python worker process (isolated mode, empty environment, no token) with a limit of 1 s per message; the length limit alone does not prevent catastrophic backtracking (`(a+)+$` takes seconds on 27 characters and hours on 40). If the limit is exceeded, the worker is killed and the call returns an error.

Before it accepts any input, the worker limits itself (not via `preexec_fn`, which is unsafe in a multi-threaded parent):

| Protection | Value | Effect |
|---|---|---|
| `RLIMIT_CPU` | 130 s CPU time (hard limit 135 s) | ends a runaway worker even if nobody kills it |
| `RLIMIT_AS` | 256 MiB address space | memory errors end the worker (an idle worker needs about 30 MiB) |
| `PR_SET_PDEATHSIG` (Linux) | `SIGKILL` | the worker is killed when the MCP server dies, including `SIGKILL` of the server |
| parent check | — | if the server died before the signal was registered, the worker exits immediately |

These are resource limits, not a sandbox: the worker still runs with the user's file system and network permissions. On **Linux** all four apply, and a worker that cannot set them refuses to start. On **macOS** the resource limits are applied where the platform supports them, but there is no parent-death signal: a worker orphaned by a crashed server ends at the latest after its CPU limit, or when it reads end-of-file once it is idle. **Windows** supports none of these limits.

### Media concurrency

At most `WHATSAPP_MEDIA_MAX_CONCURRENT` (default 2) media uploads or downloads run in parallel; additional requests receive `503` immediately (no queueing). This bounds the bridge's memory for media to about 2 × 64 MiB. The MCP server runs tools one at a time, so at most one ffmpeg process exists. Not yet limited: the number of parallel text sends and REST connections in general (rate limiting is planned for stage 09).

### Graceful shutdown

On `SIGINT`/`SIGTERM` the bridge first reports `stopping` (not ready), then stops accepting requests, lets running requests finish for up to 15 s, then cancels remaining operations, closes the HTTP server, **disconnects** the WhatsApp socket and closes the databases. It never logs out: the linked device and the session stay valid. Leftover temporary download files (`.partial-*`) are removed at start and shutdown.

### MCP server shutdown

The MCP server (stdio) does not use the SDK's `FastMCP.run()`: with MCP SDK 1.6.0 it never ended on stdin EOF, and tools ran inside the event loop, so nothing could react while a tool was blocking. `lifecycle.py` runs the server instead:

- **Tools in a worker thread, one at a time.** Every tool call runs in its own daemon thread; an asynchronous slot lets only one call run at any time, as before (no additional parallelism, no thread pool). A call cancelled by the client keeps the slot until its thread has really ended. At most 16 calls wait for the slot; further calls are refused at once (*"Not executed: too many tool calls are waiting …"*, send tools *"Not sent …"*), so a flooding client cannot grow the queue without bound. Each call opens its own SQLite connection and HTTP session in that thread; nothing is shared between threads. Tool names, signatures and schemas are unchanged.
- **One stdin reader.** The SDK's stdin reader remains the only reader. Two relays pass the SDK's message streams on unchanged and only note request ids; after EOF the inbound relay keeps the stream to the session open, so requests received before EOF are still answered.
- **Public SDK interfaces only:** `stdio_server(stdout=…)` (the same stdout file the SDK would create, wrapped only to count completed writes), the low-level `Server` with its handler decorators and FastMCP's public `list_tools`/`call_tool`/… methods. A test compares capabilities and handlers with FastMCP's own wiring and pins SDK 1.6.0; the code has to be reviewed again with the SDK upgrade in stage 08.
- **Triggers:** stdin EOF, `SIGTERM`, `SIGINT` (also as PID 1 without init), a failing stdout or a failing SDK session. Repeated triggers are ignored; the signal handler only schedules the shutdown on the event loop.

Sequence:

1. **No new tool calls.** Calls that have not started (waiting or arriving later, also requests received just before EOF) are answered with an error *"Not executed: the MCP server is shutting down"* (send tools: *"Not sent …"*). Other requests (`tools/list`, `ping`) are still answered. Registered child processes (regex worker, ffmpeg) are killed immediately; `wait_for_message` returns at its next poll; a send that has not reached `POST /api/send` is not sent.
2. **Grace period of 7 s** for a running call; its answer is written to stdout.
3. **Exit code 0** (controlled) when every received request has been answered and written and no call is running. Idle, this takes well under a second.
4. **Forced exit, code 3**, if a call is still running after 7 s (typically a bridge request that has not answered): the call is answered as interrupted (a send already handed to the bridge: *delivery status unknown*), remaining answers get 1 s, child processes are killed again and reaped (1 s), then the process ends. Total at most about 9 s, below the Compose `stop_grace_period` of 15 s of the `mcp` service. The interrupted thread ends with the process; nothing is resumed or repeated at the next start.
5. **Exit code 1** if stdout or the SDK session failed (answers may be lost); running calls still get the grace period. SDK 1.6.0 ends its session on some invalid client input (e.g. an unknown request method or a request before `initialized`); the server then ends with code 1 instead of hanging (before: traceback on stderr). Code 2 remains the configuration error.

The process always ends with `os._exit` after these steps, because the SDK reads stdin in a worker thread that cannot be interrupted. Before that, child processes are killed (via pidfd, so a reused PID can never be hit; only processes the server registered itself) and reaped, and log handlers are flushed. stdout carries only complete JSON-RPC lines; all shutdown messages go to stderr as log events (`mcp_server_stopping`, `tool_call_refused`, `tool_call_cancelled`, `tool_call_interrupted`, `mcp_child_terminated`, `mcp_shutdown_timeout`, `mcp_transport_failed`, `mcp_server_stopped`) with reason, tool name, counters and exit code only — no recipients, contents, paths or tokens.

Limits: a running tool cannot be stopped from outside except by ending the process (Python threads cannot be interrupted); the grace period bounds this. A `SIGTERM` during startup (before the event loop runs, e.g. while the send policy is fetched, at most 8 s) is recorded and handled right after (tested: exit 0 without any MCP output right after the policy answer); the shutdown time limits therefore apply from a running server on. `SIGKILL` bypasses all of this: ffmpeg then ends when its input or output ends, the regex worker through its parent-death signal.

### Pairing and headless operation

- **Unpaired** device: the QR code is shown only if stdout is an interactive terminal (TTY), determined by a real terminal query on stdout (`TCGETS` on Linux; a character device such as `/dev/null` is not a terminal, and a failed query counts as no terminal). It is written to stdout, never to the logs. Without a terminal the bridge logs `pairing_requires_terminal` and exits with code 1 **before** connecting to WhatsApp. Pair once interactively, e.g. `go run .` in a terminal (later: `docker compose run --rm -it bridge`).
- **Paired** device: the bridge starts without any terminal — suitable for Docker, systemd and automatic restarts. No QR code is shown, and stdout stays empty.
- The REST listener opens **before** WhatsApp is contacted (a port conflict stops the bridge without any connection attempt), so `GET /api/health` answers `503` with `pairing` or `connecting` until the login is confirmed.

### Health and readiness

The bridge distinguishes:

| Question | Signal |
|---|---|
| Does the process live? | any HTTP answer, including `401` |
| Does the REST API accept requests? | `rest: true` |
| Is WhatsApp connected and authenticated? | `whatsapp: "connected"` |
| Ready? | `ready: true` = REST accepts requests **and** WhatsApp confirmed the login of the current connection |

WhatsApp states (`whatsapp` field):

| State | Meaning |
|---|---|
| `connecting` | start or reconnect; socket may exist, login not confirmed |
| `pairing` | unpaired device waits for the QR scan (interactive start only) |
| `connected` | WhatsApp confirmed the login (`events.Connected`, emitted after the server's connect success) and the client still reports an open, logged-in socket |
| `degraded` | connected, but keepalive pings fail (`KeepAliveTimeout`); back to `connected` on `KeepAliveRestored` |
| `disconnected` | connection lost or refused (`Disconnected`, `StreamReplaced`, `TemporaryBan`, `ClientOutdated`, `ConnectFailure`, CAT refresh error); whatsmeow may reconnect automatically |
| `logged_out` | the device was unlinked (`LoggedOut`); final until re-pairing |
| `stopping` | shutdown started; final |

An open socket alone is never `connected`: `IsConnected()` is true before the login, and whatsmeow's `IsLoggedIn()` stays true after a socket drop until the next stream error. The bridge therefore takes the state from the events and additionally re-checks both local client flags on every health request (no network, no database): a socket that dropped without an event is reported as `disconnected`. A `Connected` event that arrives after its socket is already gone is ignored. `logged_out` and `stopping` cannot be left by late events. Readiness is a point-in-time statement; it does not guarantee that a particular message is delivered.

**Log events:** `bridge_ready first=true` when the bridge is ready for the first time, `bridge_ready first=false` each time readiness returns after a reconnect, `bridge_not_ready whatsapp=<state>` when it is lost (including shutdown). Before this change, `bridge_ready` was logged as soon as the socket was open. Additionally `whatsapp_connection_lost reason=<stream_replaced|temporary_ban|client_outdated|connect_failure|cat_refresh_failed>` and `whatsapp_keepalive_restored`. If the login is not confirmed within 60 s of the start, the bridge exits with `whatsapp_connect_failed` (code 1), as before.

**`GET /api/health`** requires the bearer token like every route (`401` without it, the state is not revealed). It returns `200` when ready and `503` otherwise; the body always describes the state and contains nothing else — no IDs, phone numbers, JIDs, session data, paths, fingerprints or library errors. It does not query a database or WhatsApp and has no side effects. Synthetic examples:

```json
{"live":true,"rest":true,"whatsapp":"connected","ready":true,"policy_version":2}
{"live":true,"rest":true,"whatsapp":"connecting","ready":false,"policy_version":2}
```

**`whatsapp-client healthcheck`** queries this endpoint from inside the same host or container, so a distroless image needs no curl, wget or shell:

- It reads the same configuration as the bridge (`WHATSAPP_BRIDGE_HOST`/`_PORT`, `WHATSAPP_BRIDGE_TOKEN` or `_FILE`); the token is never a command-line argument and never printed. It opens no session or database, creates no directory and never contacts WhatsApp.
- There is no URL option. The target is derived from the bind host: loopback as configured, `localhost` → `127.0.0.1`, a wildcard bind (`0.0.0.0`, `::`) → loopback, otherwise only an address assigned to a local interface (a host name must resolve to one). Anything else is refused (`invalid_target`), so the token never leaves the host even if DNS points elsewhere.
- No proxy, no redirects (a `3xx` is a failure), no keep-alive, 4 KiB response limit, 3 s in total.
- The answer must be `200` or `503` with exactly the documented fields, a known state, `policy_version` 2 and `ready == (rest && whatsapp == "connected")`; anything else is a failure (fail closed).

| Exit code | Meaning | Output on stderr (synthetic) |
|---|---|---|
| `0` | ready | `healthcheck: ready` |
| `1` | not ready (`503`) | `healthcheck: not ready (rest=true whatsapp=connecting)` |
| `1` | `401`, timeout, connection error, invalid/contradictory/too large answer, redirect, invalid target | `healthcheck: failed: unauthorized` (or `timeout`, `connection_failed`, `invalid_response`, `inconsistent_response`, `response_too_large`, `unexpected_status`, `invalid_target`) |
| `1` | invalid configuration or arguments | `healthcheck: configuration error: <variable name and rule, no values>` |

Exit code `2` is not used because Docker reserves it for health checks. `whatsapp-client` with an unknown subcommand or argument exits with `2` and does not start the bridge.

### Dependency security status

The MCP server uses `requests` ≥ 2.34.2 and `urllib3` ≥ 2.8.0, which fix all advisories known for the previous versions (2.32.3 and 2.3.0). `pip-audit` and `osv-scanner` still report advisories for the MCP SDK and its HTTP stack (`mcp`, `starlette`, `anyio`, `h11`), and for `certifi`, `idna`, `pygments` and `python-dotenv`. The server only uses the stdio transport and talks plain HTTP to the bridge on loopback, so the affected HTTP-server, TLS and CLI code paths are not expected to be reachable in local use; these packages will be updated with a full re-audit before remote use. The bridge's remaining `golang.org/x/net` findings concern HTTP/2 code that the loopback HTTP/1.1 API does not use.

Container images (osv-scanner 2.7.1, govulncheck 1.10.0, development images of 2026-12-07), open findings:

| Scan | Findings |
|---|---|
| govulncheck, bridge binary | 8 (`golang.org/x/net` incl. HTTP/2 and `html`, `golang.org/x/crypto/openpgp`) |
| osv-scanner, bridge image (distroless) | 16 Debian (`glibc`, `openssl`) |
| osv-scanner, MCP image | 705 Debian (mostly libraries pulled in by `ffmpeg`, e.g. `x264`, `tiff`, `openjpeg2`, `libxml2`) and 35 PyPI |

They are not assessed yet; no statement on exploitability or reachability is made. A complete assessment is mandatory before any production deployment: the MCP SDK and HTTP stack in stage 08, all other relevant findings (base images, ffmpeg libraries, Go modules) in stage 09.

## Technical Details

1. Claude sends requests to the Python MCP server
2. The MCP server queries the Go bridge for WhatsApp data or directly to the SQLite database
3. The Go accesses the WhatsApp API and keeps the SQLite database up to date
4. Data flows back through the chain to Claude
5. When sending messages, the request flows from Claude through the MCP server to the Go bridge and to WhatsApp

## Troubleshooting

- If you encounter permission issues when running uv, you may need to add it to your PATH or use the full path to the executable.
- Make sure both the Go application and the Python server are running for the integration to work properly.

### Authentication Issues

- **QR Code Not Displaying**: The QR code is only printed if stdout is an interactive terminal. If the bridge logs `pairing_requires_terminal`, start it once in a terminal (not with redirected output, not as a background service). If issues persist, check if your terminal supports displaying QR codes.
- **WhatsApp Already Logged In**: If your session is already active, the Go bridge will automatically reconnect without showing a QR code.
- **Device Limit Reached**: WhatsApp limits the number of linked devices. If you reach this limit, you'll need to remove an existing device from WhatsApp on your phone (Settings > Linked Devices).
- **No Messages Loading**: After initial authentication, it can take several minutes for your message history to load, especially if you have many chats.
- **WhatsApp Out of Sync**: If your WhatsApp messages get out of sync with the bridge, delete both database files (`whatsapp-bridge/store/messages.db` and `whatsapp-bridge/store/whatsapp.db`) and restart the bridge to re-authenticate.

For additional Claude Desktop integration troubleshooting, see the [MCP documentation](https://modelcontextprotocol.io/quickstart/server#claude-for-desktop-integration-issues). The documentation includes helpful tips for checking logs and resolving common issues.
