# AGENTS.md

Binding working instructions for AI coding agents (OpenCode, Claude Code and others) in this repository. Read this file completely before changing anything. User-facing documentation lives in [README.md](README.md) and [.env.example](.env.example); this file does not repeat it, it tells you how to work here.

## 1. Project

**whatsapp-mcp** is a self-hosted WhatsApp MCP server: an AI client (via the Model Context Protocol) can read permitted WhatsApp chats and send messages to permitted recipients through a personal WhatsApp account linked as a companion device.

Fork lineage: [lharries/whatsapp-mcp](https://github.com/lharries/whatsapp-mcp) (original) → [quauhtlimtz/whatsapp-mcp](https://github.com/quauhtlimtz/whatsapp-mcp) (maintained fork: whatsmeow updates, `wait_for_message`, interactive replies) → this fork, which adds the security hardening described below. Git remotes `original`, `upstream` and `deployment-reference` are fetch-only; push goes to `origin` only.

| Component | Status |
|---|---|
| Go bridge (`whatsapp-bridge/`): whatsmeow client, SQLite storage, authenticated REST API | implemented |
| Python MCP server (`whatsapp-mcp-server/`): MCP tools over **stdio** | implemented |
| `whatsmeow-patched/`: vendored whatsmeow source (2026-10-06 snapshot), used through a `replace` directive in `go.mod` | implemented, external code |
| Deny-by-default chat storage, deny-by-default sending with a recipient allowlist, MCP tool groups | implemented |
| MCP Streamable HTTP transport | **planned** (stage 08) |
| Container images (`deploy/Dockerfile.*`, `deploy/build-images.sh`) | implemented |
| Compose deployment per account (`deploy/compose.yaml`, `compose.sh`, `init-account.sh`, `preflight.py`) | implemented; tested against synthetic inventories, `compose config` and with rootless Podman 4.9.3 + synthetic accounts and a fake bridge (stages 07.4d–07.4h, 07.5d); first real pairing and headless operation of a dedicated test account (stage 07.5); **Docker Engine untested** (stage 07.8) |
| Encrypted offline backup (`compose.sh <account> backup [--plan] [--include-downloads]`, `deploy/backup.py`, `deploy/backup_reader.py`) | implemented (stage 07.7b); synthetic tests, mutations and a rootless Podman acceptance with synthetic accounts and throwaway keys only; real sessions/keys: 07.7f; `RUNTIME=docker` refused until 07.8. Since 07.7d: start counter checked (never archived), backup proof for registered instances |
| Restore, session registry, marker, quarantine (`compose.sh <account> restore --plan\|--stage\|--activate\|--status …`, `compose.sh <account> session --status\|--register\|--retire <id>`, `deploy/restore.py`, `deploy/restore_worker.py`, `deploy/registry.py`) | implemented (stage 07.7c); synthetic tests, mutations and a rootless Podman acceptance with synthetic accounts, data and throwaway keys only; real sessions/keys and the explicit registration of the paired test accounts: 07.7f; `RUNTIME=docker` refused until 07.8. Releasing a quarantined instance: **not implemented**. Accounts without registry entry are refused by `start-bridge`, `pair` (non-empty session) and `run-mcp` |
| Bridge schema guard (S5) and start counter (S1) (`whatsapp-bridge/schema_guard.go`, `session_generation.go`, `testdata/schema_compat.json`) | implemented (stage 07.7d); Go tests with synthetic databases (bridge only in the isolated harness), Go mutations in an outer network namespace, acceptance of the dev image with `--network none` and synthetic directories only |
| Update and rollback (`compose.sh <account> update --plan\|--apply\|--resolve <id>`, `compose.sh <account> rollback --plan\|--apply`, `deploy/update.py`; backup proofs and deployment records in `deploy/registry.py`) | implemented (stage 07.7d); synthetic tests, mutations and a rootless Podman acceptance with synthetic accounts, the fake bridge and throwaway keys only; real sessions: 07.7f; `RUNTIME=docker` refused until 07.8. A database migration stage: **not implemented** |
| Native multi-account support in one bridge | **planned, optional** (stage 14) |

**Risk:** whatsmeow uses the *unofficial* WhatsApp Web multi-device protocol. Accounts can be temporarily or permanently banned, and WhatsApp regularly rejects outdated client versions (`Client outdated (405)`). Use a dedicated test account for experiments.

## 2. Repository layout

```text
.
├── AGENTS.md, README.md, .env.example, INTERACTIVE-REPLIES.md (Spanish notes on interactive replies)
├── testdata/
│   ├── sync_policy_vectors.json       shared Go/Python vectors: chat JIDs, policy configs, fingerprints, policy_version
│   ├── schema_compat.json             versioned schema compatibility rule (whatsmeow version/compat/tables, messages.db fingerprint, image label); bound by Go and deploy tests
│   └── mcp_tool_schemas_baseline.json frozen MCP tool input schemas (signature regression test)
├── whatsapp-bridge/                   Go module "whatsapp-client" (package main)
│   ├── main.go            subcommand dispatch, startup, whatsmeow events → lifecycle, message store, sendWhatsAppMessageEx, REST route table
│   ├── config.go          env configuration and validation (host, port, token, policies, dirs, limits, log)
│   ├── token_file.go      WHATSAPP_BRIDGE_TOKEN_FILE: exclusive token source, secure file reading
│   ├── auth.go            bearer-token middleware (constant-time), HTTP server construction
│   ├── httpbody.go        request body limit, strict single-object JSON decoding
│   ├── requestlog.go      server-generated request IDs, request logging with fixed route names
│   ├── logging.go         slog setup, whatsmeow log adapter (no library text, mapped events only)
│   ├── lifecycle.go       pairing (TTY only), graceful shutdown
│   ├── readiness.go       lifecycle state machine (connecting … stopping), readiness, GET /api/health
│   ├── healthcheck.go     `whatsapp-client healthcheck`: local target, no proxy/redirects, strict response check
│   ├── timeouts.go        all timeouts; send outcomes sent/failed/unknown/denied and their HTTP codes
│   ├── sync_policy.go     chat storage policy (WHATSAPP_CHAT_*), chat JID parsing, policySemanticsVersion
│   ├── schema_guard.go    S5: read-only schema check of both databases under the session lock before any write; re-check before the writing open
│   ├── session_generation.go  S1: the bridge's start counter `session.generation`, raised after the guard, before any database is opened for writing
│   ├── send_policy.go     SendPolicy, normalizeRecipient (the only recipient parser), send allowlist fingerprint
│   ├── send_handler.go    POST /api/send and POST /api/send/check, injectable dependencies for tests
│   ├── monitor.go         /api/monitor (dynamic monitoring list), GET /api/policy
│   ├── media_files.go     upload reads via os.Root, download writes, limits, concurrency slots
│   ├── runtime_dirs.go    runtime directories (incl. optional WHATSAPP_MESSAGES_DIR), private permissions, overlap/symlink/hard-link checks, no-migration guard
│   ├── fileperm_unix.go / fileperm_other.go   umask, owner and link-count helpers per platform
│   ├── sessionlock*.go    exclusive session lock (`session.lock`, flock) before any database is opened; Linux only, other platforms refuse
│   ├── rlimit*.go         WHATSAPP_MAX_OPEN_FILES: lowers and verifies RLIMIT_NOFILE at start (bridge and healthcheck)
│   ├── tty_linux.go / tty_other.go   real terminal query (TCGETS) for the pairing decision; non-Linux: never a terminal
│   ├── bridge_harness_linux_test.go  the only way tests run the real bridge: isolated helper in its own network namespace
│   └── *_test.go          Go tests (synthetic data only)
├── whatsapp-mcp-server/               Python 3.11 project managed with uv
│   ├── main.py            MCP tool functions, TOOL_GROUPS, build_server, effective_groups, stdio entry point
│   ├── lifecycle.py       stdio lifecycle: ToolRunner (one tool call at a time in a worker thread), relays, EOF/signal shutdown, exit codes
│   ├── shutdown.py        shutdown state shared with tool code: stopping/begin_send, child process registry (pidfd)
│   ├── config.py          env configuration (shared names with the bridge), token file, chat policy mirror, POLICY_VERSION, internal HTTP endpoint
│   ├── bridge_client.py   the only HTTP client to the bridge: token header, fixed paths, single pinned transport adapter, no redirects/proxies, deadlines, size limit
│   ├── privacy.py         policy verification against GET /api/policy, read-only filtered access to messages.db
│   ├── send_guard.py      send-tool registration from send_mode, /api/send/check pre-check, refusal texts
│   ├── whatsapp.py        tool implementations (SQLite reads, bridge calls)
│   ├── media_files.py     upload file checks (dir_fd, O_NOFOLLOW), temporary voice files
│   ├── audio.py           ffmpeg conversion via file descriptors (no paths, no shell)
│   ├── regex_guard.py     isolated regex worker for wait_for_message (time, CPU, memory, parent-death limits)
│   ├── app_logging.py     privacy-preserving stderr logging
│   ├── pyproject.toml, uv.lock, .python-version
│   └── tests/             unittest suite; fakes.py and synthetic_db.py provide synthetic doubles
├── deploy/
│   ├── Dockerfile.bridge  Go build → distroless base-debian13, UID 10001, HEALTHCHECK via `whatsapp-client healthcheck`
│   ├── Dockerfile.mcp     uv build → python slim + ffmpeg, UID 10001; target `test` runs the suite (never shipped)
│   ├── build-images.sh    builds both images from one source state; release (clean tree) or --dev; local tags only, no push
│   ├── compose.yaml       one project per account: bridge, mcp (profile mcp), bridge-pair (profile pairing); external volumes
│   ├── compose.secret-bind.yaml  alternative token mount (read-only bind instead of a Compose secret)
│   ├── compose.sh         wrapper: <account> <operation> | <account> import-upload <file> | <account> backup [--plan] [--include-downloads] | <account> restore … | <account> session … | <account> update … | <account> rollback …, fixed operation allowlist, no argument passthrough
│   ├── init-account.sh    explicit account initialisation (volumes, upload dir, token owner via podman unshare, token uniqueness); --plan
│   ├── preflight.py       stdlib only: strict account-file parser, network/route/volume/image/UID-mapping checks, Compose invocation
│   ├── upload_import.py   stdlib only: import-upload source checks (wrapper side) and the helper run via `podman unshare`
│   ├── token_check.py     stdlib only: token uniqueness across the accounts (safe reading, in-memory comparison; helper run via `podman unshare`, prints only a verdict)
│   ├── backup.py          stdlib only: encrypted offline backup (config, plan, offline checks, verified reader container, stream validation, age, SSH signature, atomic publication)
│   ├── backup_reader.py   stdlib only: reader run inside the reader container (session lock, file/DB checks, TAR format 1, manifest) and the host-side StreamValidator
│   ├── restore.py         stdlib only: restore plan/stage/activate/status (signature over an unnamed ciphertext copy before decryption, strict manifest, staging volumes, verified worker container, quarantine activation)
│   ├── restore_worker.py  stdlib only: worker run inside the worker container (write/copy/compare; stream validation, read-back hashes, integrity, supported schema, identity features under an in-memory HMAC key)
│   ├── update.py          stdlib only: update --plan/--apply/--resolve, rollback --plan/--apply, mandatory-backup check, sanitised log export
│   ├── registry.py        stdlib only: session registry (atomic JSON, lock), session marker helper (via `podman unshare`), generation, start guards, `session` operation
│   ├── account.conf.example  synthetic account file
│   └── tests/             deployment tests (FakeHost: synthetic engine, routes and UID mapping; compose config with two accounts)
├── .dockerignore                      allowlist of the build context (context = repository root)
└── whatsmeow-patched/                 external library source; do not modify (see §9)
```

Not versioned, never commit: `whatsapp-bridge/store/` (session `whatsapp.db` with keys, `messages.db`), token files, `whatsapp-bridge/media/`, the built binary `whatsapp-bridge/whatsapp-client`, `whatsapp-mcp-server/.venv/`, `.opencode/` (local client configuration), any `.env` with real values. Generated but versioned: `go.sum`, `uv.lock` (change only through approved dependency work).

## 3. Architecture rules (binding)

1. **The Go bridge is the security boundary.** Every authorization decision that protects WhatsApp (sending, storing, media access) is enforced in the bridge. The Python MCP server is the MCP integration layer; its checks are additional, never the only ones.
2. **No bypass of the bridge.** Python never talks to WhatsApp directly. It reaches the bridge only through `bridge_client.py` (fixed `ALLOWED_PATHS`) and reads `messages.db` only read-only through `privacy.py`.
3. **Order in REST handlers:** authentication (middleware for the whole mux) → bounded body decoding → syntax checks → recipient normalization → policy decision → only then media slots, file reads, uploads and WhatsApp calls. A refused request must have no side effects.
4. **One recipient parser.** `normalizeRecipient` in `send_policy.go` is used for `WHATSAPP_SEND_ALLOWLIST` and for every request. Do not add a second parser or pass unnormalized recipients to `sendWhatsAppMessageEx`.
5. **Storage and sending are independent.** The chat allowlist never permits sending; the send allowlist never permits storing or reading. Do not couple them.
6. **Deny by default.** Unset or empty configuration means: nothing stored, nothing readable, nothing sent, no MCP tools. Errors, unknown values and unverifiable policies deny; never fall back to "all".
7. **Explicit tool groups.** Tools are registered only for groups in `WHATSAPP_MCP_TOOL_GROUPS` (`read`, `send`, `media`, `admin`). No wildcard, no implicit group. Send tools additionally require the bridge to report `send_mode` `allowlist` or `all` at startup.
8. **Identities are distinct.** A phone-number JID, a LID and a group JID are different recipients and chats. Never map one to another automatically, never derive group permissions from members.
9. **No automatic retries of sends.** `unknown` (HTTP 504, read/total timeout, connection lost after sending) means *possibly delivered*. Report it; never resend. `denied`/`invalid_recipient` and a failed connection attempt mean *definitely not sent*.
10. **No confidential data in logs** (see §4). Request IDs are generated by the bridge; incoming `X-Request-ID` is ignored.
11. **Policy versions must match.** `GET /api/policy` carries `policy_version` (currently 2, `policySemanticsVersion` in `sync_policy.go`, `POLICY_VERSION` in `config.py`, `testdata/sync_policy_vectors.json`). Change all three together whenever the meaning of policy fields or fingerprints changes.
12. **Build and deploy bridge and MCP server from the same commit.** Mixed versions are unsupported. A bridge built before commit `8ac88a2` does not enforce the send policy and sends to any recipient for every token holder: never operate it.
13. **Readiness has one source.** `lifecycle` in `readiness.go` decides readiness: REST listening **and** a login confirmed by `events.Connected` for the current socket. An open socket (`IsConnected`) or a stale `IsLoggedIn` alone never means ready; `logged_out` and `stopping` are final. `GET /api/health` is authenticated like every route, reads only the lifecycle (no database, no WhatsApp call) and returns only `live`, `rest`, `whatsapp`, `ready`, `policy_version`.
14. **Session keys stay out of the messages directory.** With `WHATSAPP_MESSAGES_DIR`, `whatsapp.db` and `messages.db` live in separate, non-nested directories; no code may place session data there or move, copy or overwrite databases automatically. `messages.db` keeps the rollback journal (never switch it to WAL: read-only readers would then need a writable `-shm`).
15. **MCP server lifecycle.** The server runs through `lifecycle.run_stdio`, never `FastMCP.run()`. Tools are registered only through `ToolRunner.wrap` (worker thread, at most one call at a time, at most `MAX_WAITING_CALLS` waiting; the slot is held until the thread ends). The SDK's stdin reader stays the only stdin reader; relays pass messages on unchanged. Only public SDK interfaces are used; re-review `lifecycle.py` with every SDK upgrade (`SdkCompatibilityTests` pins 1.6.0). Every `POST /api/send` goes through `whatsapp._post_send` (`shutdown.begin_send`), every child process is registered with `shutdown.register_child`. Exit codes: 0 controlled, 1 transport/SDK failure, 2 configuration, 3 forced (grace period exceeded).
16. **Compose deployment.** Containers of an account are run only through `deploy/compose.sh` (fixed operations, no passthrough, clean environment, `--env-file /dev/null`, `--no-build`/`--pull never`). Account files are parsed by `preflight.py`, never sourced. Every account of one configuration directory needs its own effective token (stage 07.6a.1): `init-account.sh` (also `--plan`, again under the token lock right before the token owner is changed), `validate`, `start-bridge`, `pair` and `run-mcp` compare the token files of all accounts through `token_check.py` (rootless Podman: `podman unshare` helper that prints only a verdict; Docker: in-process, unreadable files deny) and refuse duplicates and every token file that cannot be verified, except the missing file of a never-initialised account; tokens and digests never leave the comparison and are never persisted; `stop-bridge`, `status`, `config` and `import-upload` never check tokens. Lock order `_init` → `<account>` → `_tokens`; `_tokens` is held only around reading/comparing (the `podman unshare` helper, a read-only `volume ls` for a missing token file) and init's token owner change, never during Compose, container starts/stops, pairing or MCP sessions, and is not inherited by Compose. Inventories are read-only and deny on failure; own networks and volumes are recognised only by exact name and labels and are never adopted, changed or removed when they do not match. Resources are created only by `init-account.sh` (backend network without DNS, volumes, upload directory, token owner; serialised host-wide by `run/_init.lock`) and by Compose (egress network, containers). The backend is `external` in Compose and must match exactly (labels, subnet, gateway, internal, IPv6 off, Podman: DNS off and `isolate=true`); a backend with DNS is refused, never migrated. Docker Engine must be ≥ 26.0.0. The MCP service never gets the session volume, egress, DNS (`dns: ["127.0.0.1"]`) or a fixed IP; the messages volume stays read-only for it; the bridge never binds to `0.0.0.0`; IPv6 is disabled in every service. Starts use the verified image IDs, never tags. `import-upload` writes only into the account's `UPLOAD_DIR` through `upload_import.py` (helper in the user namespace, source passed as an open descriptor, `RENAME_NOREPLACE`, never overwrites, never deletes anything but its own temporary file; exit 3 = published but not confirmed, never reported as "nothing imported"); it needs no engine socket and never touches session, messages, download or secret data. A container counts as holding the session unless it is `dead` or stopped without an automatic restart (`holds_session`; unknown = held). `start-bridge` never stops, replaces or recreates a container (stage 07.5d): it creates the bridge only when the account has none (`up --no-recreate`), refuses a running one (also unhealthy) and every unclear state or inventory, and starts an existing stopped container (`compose start`, same ID) only after comparing its security-relevant configuration with the resolved bridge service and the verified image ID; any difference means "explicit update required" (stage 07.7), never an automatic recreation. `status` shows the current health only for a running container. `backup` (stage 07.7b) takes the account lock, refuses while any container of the engine may hold any of the account's three volumes, never stops or starts anything, creates one reader container from the verified MCP image ID (`--network none --log-driver none`, UID 10001, read-only root and volumes, no capabilities, only `backup_reader.py` mounted besides the volumes; downloads only with `--include-downloads`; never uploads, token, keys, sockets, repository or home), compares its inspected configuration before starting it and removes only its own never-started container on a difference; the reader holds the session lock for the whole stream; plaintext exists only in pipes (reader → wrapper validator → `age`); publication is `renameat2(RENAME_NOREPLACE)` of a private staging directory after signature and verification, no fallback, no overwrite, nothing deleted automatically; exit codes 0/1/2/3 (published, unconfirmed)/4 (security refusal)/5 (staging left). Session registry and restore (stage 07.7c): `<config dir>/registry/registry.json` under `run/_registry.lock` (lock order `_init` → account locks sorted → `_registry` → `_tokens`), atomic, strictly validated, never repaired or recreated; it holds no identities, tokens or keys; markers `session.instance` are written only explicitly (`session --register`, activation), never automatically; only `active` instances may `start-bridge`/`pair`/`run-mcp` (volume identities and marker checked; `pair` also into an empty unregistered session volume); no legacy exception for unregistered sessions. `restore --stage` verifies the signature over an unnamed `O_TMPFILE` copy before `age` decrypts exactly that copy, keeps the plaintext in pipes, writes only into new staging volumes (never adopted) through one verified worker container (`--network none --log-driver none`, no TTY, UID 10001, read-only, no capabilities, only the staging volumes and the two worker files); `--activate` is explicit, needs the quarantine configuration and empty canonical volumes, refuses while any lineage instance is not retired (and for an unregistered source session), treats `UNTESTED` as not different, and leaves the instance `quarantined`; nothing is deleted, rolled back or retried automatically; exit 5 leaves `staged_incomplete`/`activating`. Schema guard, start counter, update and rollback (stage 07.7d): the bridge runs a read-only schema guard (`schema_guard.go`, rule `testdata/schema_compat.json`) under the session lock before any database file is created, opened for writing or migrated, refuses every state but fresh/supported, has no override switch, and then raises `session.generation` before the first writing open; never weaken, bypass or add a switch to either; the healthcheck touches neither. `update --plan`/`rollback --plan` are read-only; `--apply` re-checks everything under the account lock, needs (update only) a backup proof whose registry generation and start counter equal the current ones, exports the old container's logs through the positive field list (failure → no replacement), writes the deployment record and the blocking instance state `updating`/`rollback_pending` in one registry lock, removes only the verified, stopped old bridge container by full ID (never `-f`), and never creates or starts a container, pulls, changes pins, restores databases, resets generations or lifts quarantine; `start-bridge`, `pair` and `run-mcp` refuse unfinished operations and any pair other than the recorded one; `update --resolve` only finishes or withdraws after comparing containers. No `--force`/`--skip-backup`/`--ignore-generation`. Keep `compose.yaml`, `preflight.py` and `deploy/tests` consistent; `MIN_REVISION` in `preflight.py` only moves forward (currently `4d4bf63`: TTY query, session lock, `WHATSAPP_MAX_OPEN_FILES` in bridge and MCP server; older images are refused, rollbacks through the wrapper only to images from this state or later).

## 4. Security mechanisms and their limits

Implemented (details in README):

- **REST authentication:** `Authorization: Bearer <token>` on every route (including `/api/health`), compared in constant time; the token is validated at startup (length, charset, no placeholders). Tokens are never accepted in URLs or bodies.
- **Token sources:** exactly one of `WHATSAPP_BRIDGE_TOKEN` / `WHATSAPP_BRIDGE_TOKEN_FILE`. The file must be an absolute path to a regular file (last component no symlink), owned by the current user, without group/other permission bits, with one hard link, ≤ 1024 bytes; lstat, open with `O_NOFOLLOW|O_NONBLOCK`, fstat same-file check; one trailing newline allowed. Same rules in Go and Python.
- **Token uniqueness (deployment, 07.6a.1):** identical effective tokens (content minus exactly one trailing LF, case-sensitive) in two accounts of one configuration directory are refused by the wrapper; compared as HMAC-SHA256 under a per-run random key in memory only; messages name only account ids. Scope: one configuration directory; not other directories or hosts, not containers started directly with the engine, not external token changes after the check (README → *Token uniqueness*).
- **Readiness and health:** lifecycle states `connecting`, `pairing`, `connected`, `degraded`, `disconnected`, `logged_out`, `stopping`; `bridge_ready` only after the confirmed login (`first=true|false`), `bridge_not_ready` on loss. `whatsapp-client healthcheck` (exit 0 only when ready, otherwise 1) derives a local target from the bind host (loopback; wildcard → loopback; otherwise only a local interface address), uses no proxy, follows no redirects, limits the answer to 4 KiB and 3 s, and opens no session or database.
- **Configuration validation:** invalid values stop the bridge (exit code 2) before the session database is opened; error messages name variables and entry positions, never values.
- **Network:** default bind `127.0.0.1`; non-loopback must be configured explicitly and is logged. The REST API is plain HTTP and intended for loopback only.
- **Chat sync policy** (`WHATSAPP_CHAT_SYNC_MODE`, `WHATSAPP_CHAT_ALLOWLIST`, `WHATSAPP_BRIDGE_ALLOW_MONITOR_WRITE`): controls storage in `messages.db` and, mirrored in Python, every read. Python verifies the bridge policy before each data access.
- **Send policy** (`WHATSAPP_SEND_MODE`, `WHATSAPP_SEND_ALLOWLIST`): decided in the bridge for every `POST /api/send`; `POST /api/send/check` gives the same decision without side effects; refusals are `403 denied` or `400 invalid_recipient`.
- **Files:** uploads only directly inside `WHATSAPP_MEDIA_UPLOAD_DIR`, opened relative to the directory (`os.Root` in Go, `dir_fd` + `O_NOFOLLOW` in Python); regular files with one hard link only; database/key-looking files refused (heuristic). Downloads use generated names, exclusive `0600` creation, size limits.
- **Runtime directories:** `0700` directories, `0600` database files, umask `0077`, owner checks, no symlinks, no overlap (also for the optional separate messages directory, also after resolving symlinks); symlinked or hard-linked database files stop the bridge; a `messages.db` left in the store directory or a `whatsapp.db` in the messages directory stops the bridge (no automatic migration).
- **Limits:** request body (default 512 KiB), upload/download size (default 64 MiB), concurrent media operations (default 2), response size and total deadline in the Python client, timeouts as context deadlines (`timeouts.go`, `bridge_client.py`).
- **Regex worker:** `wait_for_message` patterns run in a separate process with empty environment, 1 s per match, `RLIMIT_CPU`, `RLIMIT_AS` and (Linux) `PR_SET_PDEATHSIG`, set inside the worker.
- **Internal HTTP (opt-in):** `WHATSAPP_BRIDGE_INTERNAL_HTTP` releases exactly one canonical IPv4 `A.B.C.D:PORT` in 10/8, 172.16/12 or 192.168/16 for plain `http`; `WHATSAPP_BRIDGE_URL` must equal `http://<endpoint>` exactly. Every bridge request uses a session with a single transport adapter pinned to the configured base URL (scheme, host, port re-checked).
- **Errors and logs:** fixed error categories instead of library/exception text; whatsmeow text is never logged; stdout is reserved (MCP protocol / QR code).
- **Shutdown (bridge):** `SIGINT`/`SIGTERM` drain requests (15 s), cancel operations, disconnect without logout, close databases, remove `.partial-*` files.
- **Shutdown (MCP server):** stdin EOF, `SIGTERM`, `SIGINT` stop new tool calls, kill registered children (regex worker, ffmpeg), give a running call 7 s, then answer it as interrupted (send already handed over: *delivery unknown*) and exit 3; otherwise exit 0. A send not yet handed to the bridge is never started after the shutdown began; nothing is retried.

- **Session registry and restore (07.7c):** registry with lifecycle states and conservative generation; session marker; signature before decryption over the exact decrypted bytes; strict manifest and archived-config validation; staging in new volumes; duplicate protection by lineage plus optional identity comparison; activation only into quarantine; start guards in `start-bridge`, `pair`, `run-mcp`.
- **Schema guard, start counter, update and rollback (07.7d):** read-only S5 guard before every write path of the bridge (8 states, older/newer/unknown/corrupt/incomplete/missing registered DB refused, identity re-check before the writing open); bridge start counter `session.generation` (S1) observed by the registry; explicit update/rollback with mandatory backup proof, schema-label and image checks, sanitised log export (O4), crash-safe deployment records and blocking states.

Known limits — state them, do not paper over them:

- **Same OS user is not isolation.** An agent with shell access under the bridge's user can read the token, change the configuration and restart the bridge. The send policy protects against API clients, not against OS-level access. Decision E4: local development keeps the same user (this limit applies there); production uses a separate service user, and the agent gets no Docker daemon access and no `docker` group membership. Access to the Docker daemon, the `docker` group or the rootless Podman user equals access to every account.
- **Client-side `ask` permissions are not a security boundary.** The MCP client answers them; OpenCode with `session.permissions: "autoaccept"` approves every request automatically (observed in practice). Use client rules only as an additional `deny`.
- **The recipient allowlist is not rate limiting.** An allowed recipient (or an allowed group with all its members) can receive any number of messages; rate limiting is planned (stage 09).
- **Regex resource limits are not a sandbox.** The worker keeps the user's filesystem and network permissions; macOS has no parent-death signal, Windows none of the limits.
- **Unofficial WhatsApp protocol:** ban risk and forced client updates (see §1).
- Send-allowlist changes need a bridge restart; send-tool registration is decided once at MCP server startup.
- Readiness is a snapshot and does not guarantee delivery of a particular message. whatsmeow dispatches events asynchronously; a late `Disconnected` of an old connection can report `disconnected` although a new connection works (fail closed until the next `Connected`).
- **Internal HTTP is plain text and unauthenticated.** With `WHATSAPP_BRIDGE_INTERNAL_HTTP` the token, recipients and message texts cross the backend network unencrypted; a private IP does not prove the bridge's identity, and `cap_drop ALL` does not rule out every network attack. Only for an isolated per-account network with exactly bridge + MCP server; TLS/pinning is open (stages 09/10). `WHATSAPP_SEND_MODE=all` still needs a loopback bind.
- **A running tool thread cannot be interrupted.** The MCP shutdown bounds it by the grace period and the forced exit; ending a call (shutdown, client cancellation) does not cancel a bridge request that is already under way — its outcome may be unknown.

Never claim more protection than the code provides.

## 5. Configuration

Configuration comes only from environment variables; nothing is loaded from files automatically. Complete reference: README → *Configuration*, *Chat storage policy*, *Send policy*; template: `.env.example`.

| Variable | Read by | Default | Note |
|---|---|---|---|
| `WHATSAPP_BRIDGE_TOKEN` | both | – | required by the bridge; by the MCP server as soon as any tool group is enabled |
| `WHATSAPP_BRIDGE_TOKEN_FILE` | both (and `healthcheck`) | – | alternative to `WHATSAPP_BRIDGE_TOKEN`; both set = error |
| `WHATSAPP_BRIDGE_HOST`, `WHATSAPP_BRIDGE_PORT` | bridge | `127.0.0.1`, `8080` | |
| `WHATSAPP_BRIDGE_URL`, `WHATSAPP_MESSAGES_DB` | MCP server | `http://127.0.0.1:8080`, `whatsapp-bridge/store/messages.db` | plain `http` only for loopback or exactly `http://<WHATSAPP_BRIDGE_INTERNAL_HTTP>` |
| `WHATSAPP_BRIDGE_INTERNAL_HTTP` | MCP server | empty (off) | one `A.B.C.D:PORT` in RFC 1918 networks; plain http on an isolated container network only |
| `WHATSAPP_CHAT_SYNC_MODE` | both (must match) | `none` | `none`, `allowlist`, `all` |
| `WHATSAPP_CHAT_ALLOWLIST` | both (must match) | empty | canonical chat JIDs |
| `WHATSAPP_BRIDGE_ALLOW_MONITOR_WRITE` | both (must match) | `false` | |
| `WHATSAPP_SEND_MODE` | bridge | `none` | `none`, `allowlist`, `all` (`all` only on loopback) |
| `WHATSAPP_SEND_ALLOWLIST` | bridge | empty | recipients; only allowed with `allowlist`; empty list = nobody |
| `WHATSAPP_MCP_TOOL_GROUPS` | MCP server | empty | `read`, `send`, `media`, `admin` |
| `WHATSAPP_STORE_DIR`, `WHATSAPP_MEDIA_DOWNLOAD_DIR` | bridge | `store`, `media/downloads` | |
| `WHATSAPP_MESSAGES_DIR` | bridge | empty (= store dir, legacy layout) | separate directory for `messages.db`; no automatic migration |
| `WHATSAPP_MEDIA_UPLOAD_DIR` | both (same directory) | `media/uploads` | |
| `WHATSAPP_BRIDGE_MAX_REQUEST_BYTES`, `WHATSAPP_MEDIA_MAX_UPLOAD_BYTES`, `WHATSAPP_MEDIA_MAX_DOWNLOAD_BYTES`, `WHATSAPP_MEDIA_MAX_CONCURRENT` | bridge (upload limit also MCP server) | 512 KiB, 64 MiB, 64 MiB, 2 | |
| `WHATSAPP_LOG_LEVEL`, `WHATSAPP_LOG_FORMAT`, `WHATSAPP_LOG_TIMEZONE` | both | `INFO`, `text`, `Europe/Zurich` | |
| `WHATSAPP_MAX_OPEN_FILES` | both (and `healthcheck`) | `1024` | `RLIMIT_NOFILE` ceiling (256–65536) each process sets for itself and its children at start; never raises the hard limit (bridge: an inherited soft limit below the configured value is raised to hard-1 by the Go runtime before `main` and is not preserved); invalid value or failure stops the process |

Intended production use: **automatic sending to allowed recipients** (`WHATSAPP_SEND_MODE=allowlist`) without a manual confirmation per message. A server-side per-message approval is an optional future extension, not a requirement.

In code, docs, tests and examples use only synthetic values (e.g. `10000000001`, `100000000000001@lid`, `120000000000000001@g.us`, `openssl rand -hex 32` as a token instruction). Never write real tokens, phone numbers, JIDs, names or personal paths into the repository.

## 6. Development guidelines

**Go** (bridge)
- Follow the existing style; run `gofmt`. Tested toolchain: **Go 1.26.11** (`go.mod` declares `go 1.26.0`; older patch releases have known stdlib vulnerabilities). CGO is required (`go-sqlite3`).
- Bound every WhatsApp, SQLite and HTTP operation with a context deadline from `timeouts.go`; derive request work from `r.Context()`.
- Handle every error explicitly; expose only categories (`errorCategory`), never raw library errors, to responses or logs.
- Keep shared state race-free; the race detector must pass.
- Keep security decisions in their central place (`SendPolicy`, `SyncPolicy`, `requireBearerToken`, `MediaDirs`); keep handler dependencies injectable so tests can prove "no side effect".
- No new dependencies without approval.

**Python** (MCP server)
- Python **3.11** (`.python-version`, `requires-python >=3.11`); dependencies only through **uv** (`pyproject.toml`, `uv.lock`).
- Type annotations for new public functions; configuration only through `config.py`; all bridge calls only through `bridge_client.py`; all `messages.db` access only through `privacy.py`.
- No shell, no string-built commands (`subprocess` with argument tuples, `shell=False`); child processes get no secret environment (the regex worker runs with `env={}`).
- **stdout is the MCP stdio channel**: never print to it. Log only through `app_logging.log_event` to stderr.
- Do not change MCP tool names or signatures unless approved; `testdata/mcp_tool_schemas_baseline.json` is the reference.
- No new dependencies without approval.

## 7. Build and test commands

Run from the repository root unless noted. Use a Go ≥ 1.26.11 toolchain first in `PATH` (installation path is machine-specific).

```bash
# Go bridge
cd whatsapp-bridge
export GOTOOLCHAIN=local GOFLAGS=-mod=readonly CGO_ENABLED=1
go version                                   # must report go1.26.11 or newer
gofmt -l .                                   # must print nothing
go build -o whatsapp-client . && go version whatsapp-client
go vet ./...
go test -count=1 ./...
go test -count=1 -run 'TestSendPolicyDecisions|TestNormalizeRecipient' -v ./...   # single tests
go test -count=1 -race ./...
go mod verify

# Python MCP server
cd whatsapp-mcp-server
uv sync --locked
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -W default -m unittest discover -s tests -t .   # full suite, about 75 s
.venv/bin/python -m unittest tests.test_send_policy                                       # one module
.venv/bin/python -m unittest tests.test_send_policy.DeniedSendTests                       # one class
.venv/bin/python -I -B -c "import pathlib; [compile(p.read_text(), str(p), 'exec') for p in [*pathlib.Path('.').glob('*.py'), *pathlib.Path('tests').glob('*.py')]]"
uv lock --check && uv sync --locked --check && uv pip check
```

Container images (rootless Podman; no registry login, no push, local `localhost/…` tags only):

```bash
deploy/build-images.sh --runtime podman          # release build: requires a clean working tree
deploy/build-images.sh --runtime podman --dev    # development build of uncommitted changes (build-kind=dev)
bash -n deploy/build-images.sh && shellcheck deploy/build-images.sh
```

Compose deployment (no engine needed; `compose config` only; never initialise or start real accounts without approval):

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -I -B -W default -m unittest discover -s deploy/tests -t deploy   # ~1 s, uses Compose v5.8.1 if present
bash -n deploy/compose.sh deploy/init-account.sh && shellcheck deploy/compose.sh deploy/init-account.sh
```

Test containers use `--network none --read-only --cap-drop ALL --security-opt no-new-privileges`, private synthetic directories only, never `whatsapp-bridge/store/`. Never delete images (also your own), build caches, volumes or networks without explicit approval (see §10); never prune.

Security checks (tools installed separately; versions used so far: pip-audit 2.10.1 via `uvx`, govulncheck 1.10.0, osv-scanner 2.7.1):

```bash
(cd whatsapp-bridge && govulncheck ./...)                       # with the same Go toolchain first in PATH
(cd whatsapp-mcp-server && uv export --frozen --no-hashes --no-emit-project > /tmp/req.txt \
  && uvx pip-audit==2.10.1 -r /tmp/req.txt --no-deps --disable-pip)
osv-scanner scan source --lockfile whatsapp-mcp-server/uv.lock
git diff --check
git ls-files -mo --exclude-standard | xargs grep -nIE '\b[0-9a-f]{64}\b|Bearer [A-Za-z0-9._~+/-]{32,}|-----BEGIN'   # review hits; synthetic test fixtures exist
```

Mutation tests are not scripted in the repository. For security-relevant changes, apply targeted mutations by hand (e.g. remove the policy check, default to `all`), confirm that tests fail, restore the files and verify them byte-for-byte (`sha256sum`/`git diff --quiet`).

## 8. Testing rules

- Automated tests use **synthetic data only** (synthetic numbers/JIDs as in `tests/synthetic_db.py`, `send_policy_test.go`, random tokens from `secrets`/`crypto/rand`).
- **No real WhatsApp connection, no real messages, no real session** in automated tests. Never point a test at `whatsapp-bridge/store/` or a production database; use `t.TempDir()` / `tempfile` (private permissions).
- Tests must clean up processes they start (bridge harnesses, MCP subprocesses, regex workers, ffmpeg); leak checks exist and must keep passing.
- Never weaken a security check, assertion or limit to make a test pass; fix the cause. Do not disable tests or add retries to production code.
- Every new security feature needs negative tests (refusal, no side effect, no data in responses/logs) and, where feasible, a mutation check.
- Report test results exactly as observed; never invent or round up results. Distinguish automated from manual tests.
- Manual tests against WhatsApp (pairing, sending) require explicit approval for each run (see §10).
- **Network isolation of bridge tests (binding since stage 07.4f):** Tests that execute the real WhatsApp bridge must use independently enforced and verified network isolation before the bridge starts. Network safety must never depend on the correctness of the application under test, its terminal detection, session lock, configuration validation, or expected early exit. If isolation cannot be established, the test must fail closed without starting the bridge.
  - In Go tests, `run`/`runBridge` are called only by `isolatedHelper` in `bridge_harness_linux_test.go`, started by `launchIsolated` through `unshare --user --map-root-user --net`; the helper verifies its own network namespace, interfaces, routes and descriptors first. `TestBridgeStartsOnlyThroughIsolatedHelper` rejects any other call. Containers with the real bridge run only with `--network none`.
  - Mutation tests never start the bridge unisolated: Go mutation runs execute inside an additional outer network namespace (only `lo`), so even a mutated harness or terminal detection cannot reach WhatsApp.
  - Never relax this automatically when namespaces are unavailable: report BLOCKED instead.
- **Process limits in tests:** never change real process limits (`RLIMIT_NOFILE`, …) of the test process itself; real `setrlimit` calls run in helper subprocesses (`TestMain` simulates the limit in-process and fails if the real one changed; the Python suite checks it in `tearDownModule`).
- **No real WhatsApp connection without explicit approval.** On any violation (connection, pairing, message, production session touched): stop immediately, report the incident (cause, impact, affected tests) and wait for approval.

## 9. Git conventions

- Main branch: `master`. Push only to `origin`.
- Conventional Commits (`feat`, `fix`, `test`, `build`, `docs`, `chore`, optional scope); mark incompatible changes with `!` and a `BREAKING CHANGE:` footer.
- Small, reviewable commits; one topic per commit.
- Never commit secrets, runtime data, local client configuration (`.opencode/`) or binaries.
- Change `go.mod`, `go.sum`, `pyproject.toml`, `uv.lock` only for approved dependency work, with minimal diffs.
- **Do not modify `whatsmeow-patched/`** without explicit approval.
- No commit and no push without explicit approval in the current workflow.

## 10. How agents work in this repository

- Work in **one stage at a time**, strictly within the approved scope. Do not extend the roadmap on your own.
- Read the actual code before changing it; do not assume implementation details.
- Respect the architecture decisions in §3; if a change would contradict them, stop and ask.
- No destructive operations (deleting data or sessions, force-push, history rewrites, killing processes you did not start) without approval.
- **Container resources (binding since stage 07.3):** never delete a container image without the maintainer's explicit approval — this includes your own test and development images, untagged images and build caches. No automatic image cleanup, no `podman`/`docker` `prune`, no deletion based on set comparisons (e.g. "everything not in a baseline list"), no forced removal (`rmi -f`). Never change foreign containers, volumes or networks. If a cleanup seems useful, list the concrete candidates with a reason and wait for approval; a corrected cleanup method is not an approval. Belonging to this project is not an implicit deletion approval. Never change foreign projects. Background: in stage 07.3 a cleanup compared `podman images -a` with a baseline taken without `-a` and removed untagged intermediate images that may have belonged to other projects (build caches).
- **Persistent audit baselines:** comparison data and test baselines that must survive a restart (session/config hashes, container inventories) are never kept only under `/tmp` (WSL clears it on restart; the stage 07.2/07.3 baselines were lost that way). Use a dedicated private audit directory outside the repository, e.g. `${XDG_STATE_HOME:-~/.local/state}/whatsapp-mcp-audit/` (`0700` directories, `0600` files). Store only hashes, metadata and sanitised test results — never copies of tokens, messages or WhatsApp session data. Files are hashed without opening the databases.
- **Identity audits (binding since stage 07.7a.1):** salted hashes of low-entropy identity values (phone number / JID user part, LID user part, comparable features) are pseudonymous, not anonymous, and are never persisted — not in audit files, baselines, logs or reports. Compare them only within one run under a random HMAC-SHA256 key that exists only in memory (one domain per feature, the same key for both sides, `compare_digest`, never passed through arguments or environment); persist only the verdict `equal` / `different` / `UNTESTED`. High-entropy fingerprints (device identity, account signature key; 07.5 domain and salt unchanged) may be kept only for recovery acceptance and stay confidential. Missing features mean `UNTESTED`; different JID namespaces alone never mean different accounts. Never print fingerprints, prefixes of them or salts; identity checks only on stopped bridges with the session lock held, read-only/`immutable=1`, network isolation verified first, no private key columns.
- **During development and testing:** never send a WhatsApp message, pair a device, start or stop a user's bridge, or change client permissions without a concrete approval for that action. Approval in one stage does not carry over to the next.
- **Never retry a send** automatically, also not after `unknown`, a timeout or an error.
- Never print tokens, session data, recipients, message contents or policy fingerprints; keep secrets out of command lines and shell history (read them from files, pass them via process substitution or environment).
- On a security problem: stop, describe the finding with a severity, and wait.
- After each stage, report (§11) and wait for the next approval.

Development approvals are separate from production behaviour: in production, the bridge sends automatically to recipients in `WHATSAPP_SEND_ALLOWLIST` without asking anyone; that is intended and not an agent decision.

## 11. Status report format

Reports to the maintainer are written in **German**; times in **Europe/Zurich**.

```text
==================================================
ETAPPE: <id> – <title>
==================================================
Startzeit: YYYY-MM-DD HH:MM:SS CET
Endzeit:   YYYY-MM-DD HH:MM:SS CET
Dauer:     <duration>

STATUS: PASS | FAIL | BLOCKED
```

Then: performed work, changed files, test results (actual numbers), security review, open problems, known limitations, Git status (`HEAD`, remote, working tree), recommendation (GO/NO-GO), and finally `WARTE AUF FREIGABE`.

## 12. Roadmap and open findings

| Stage | Scope |
|---|---|
| 07 | Docker and Docker Compose; several isolated accounts |
| 07.4e | Container hardening, DNS isolation of the backend (done; `RLIMIT_NOFILE` under rootless Podman BLOCKED, see open findings) |
| 07.4f | Bridge-side session lock, application-side `RLIMIT_NOFILE`, TTY detection fix, isolated bridge test harness (done) |
| 07.4g | Upload import (`compose.sh <account> import-upload <file>`) (done); upload mount hardening investigated, moved to stage 09 |
| 07.4h | Release image acceptance: clean release build, isolated release image tests (bridge only with `--network none` / verified namespace), verification of the minimum revision and of the final deployment path, preparation of a separate pairing account; no WhatsApp connection |
| 07.5 | First QR pairing in the container (done: test account paired by the user, headless restarts without re-pairing, stable identity; finding F1) |
| 07.5d | Safe bridge lifecycle: `start-bridge` never stops, replaces or recreates a container (F1), verified start of a stopped container, `status` without stale health |
| 07.6 | Multi-account operation (done: 07.6a/07.6a.1 synthetic, 07.6b two real test accounts in parallel) |
| 07.6a.1 | Unique account tokens: identical effective tokens in different accounts of one configuration directory are refused (finding F2, fixed) |
| 07.7 | Updates and recovery; explicit update/restart operations of the bridge (replace a container only on an explicit, separately named operation; `start-bridge` refuses changed containers since 07.5d) |
| 07.7a | Backup, restore, update and recovery architecture (done; decisions and S1–S11 below) |
| 07.7a.1 | Finding D1 remediated; data-minimised identity audit (private tooling) |
| 07.7b | Backup implementation incl. synthetic tests and mutations (done, synthetic acceptance) |
| 07.7c | Restore staging, duplicate-session protection and quarantine incl. tests (done, synthetic acceptance; registry migration of the paired accounts in 07.7f) |
| 07.7d | Update and rollback incl. tests (done, synthetic acceptance): bridge-side schema guard (S5), bridge start counter (S1 improved), explicit update/rollback with mandatory backup proof (S8), sanitised log export (O4), crash-safe deployment records |
| 07.7e | Synthetic recovery fault injection |
| 07.7f | Controlled acceptance with the real test sessions |
| 07.7g | Documentation and completion |
| 07.8 | Docker Engine acceptance (incl. DNS isolation, ulimits, log rotation); binding checks from 07.5d: actual static backend IP, IPv6 sysctls, resource limits, stop signal and stop grace period, health-check timings and the complete security-relevant configuration comparison of `start-bridge` under Docker; binding check from 07.6a.1 (possible blocker for the Docker production release): the cross-account token uniqueness check must work with several accounts under Docker Engine and the dedicated service user — never by relaxed token permissions (`chmod 644` etc.), sharing tokens with other users, privileged helper containers, uncontrolled daemon access, persistent token fingerprints or bypassing the owner check |
| 08 | MCP Streamable HTTP; MCP SDK and HTTP-stack security updates with full re-audit |
| 09 | Extended security, rate limiting; review of upload mount hardening (`nosuid`/`nodev`/`noexec`) |
| 10 | Nginx and deployment |
| 11 | GitHub Actions, CI/CD |
| 12 | Optional Keycloak integration |
| 13 | Overall acceptance |
| 14 | Optional native multi-account support |
| 15 | Optional draft management and scheduled messaging (roadmap only, not implemented; see below) |
| optional | Server-side per-message approval (`WHATSAPP_SEND_APPROVAL=none\|required` as an independent dimension; bound to account, recipient and content hash; time-limited, single use; independent approval channel that the agent cannot use; same-UID Unix socket is not sufficient) |

Stage 15 (optional, approved as a roadmap item only; containerisation has priority; nothing of it is implemented):
- MCP tools `create_draft`, `list_drafts`, `get_draft`, `update_draft`, `delete_draft`, `send_draft`; a separate tool group `draft` is a possible approach.
- A separate persistent draft database per account (not `messages.db`, not the session directory).
- Drafts can be created and edited independently of the current send permission; creating or editing never sends.
- `send_draft` and scheduled sends go through the bridge's server-side recipient allowlist at the moment of sending, like every send.
- Optional scheduled sending with a configurable time zone (default `Europe/Zurich`).
- Protection against double sending; no uncontrolled retries; an unknown send outcome stays `unknown` (rule 9).
- No claim of synchronisation with drafts in the native WhatsApp apps.

Binding requirements for stage 07:
- Build bridge and MCP server images from the same Git commit.
- Run as non-root.
- Isolate accounts: separate sessions, databases, tokens, ports and media directories per account.
- Separate the agent from the bridge (no shared user/filesystem access to token and session).
- Persistent runtime volumes; regular container updates must not require re-pairing.
- Distinguish REST liveness from WhatsApp readiness; `bridge_ready` only after a confirmed WhatsApp login.
- Controlled container shutdown (`SIGTERM`, grace period ≥ the bridge's shutdown timeout).

Open findings (not fixed):
- Python advisories in `mcp`, `starlette`, `anyio`, `h11` (stage 08) and `certifi`, `idna`, `pygments`, `python-dotenv`; assessed as not reachable in local stdio/loopback use, not verified per advisory.
- `golang.org/x/net` HTTP/2 advisories (P2), not used by the loopback HTTP/1.1 API.
- MCP lifecycle: EOF/`SIGTERM`/`SIGINT` handling is verified locally and behind `compose run` with rootless Podman (07.4d/07.4e). `lifecycle.py` depends on the behaviour of MCP SDK 1.6.0 (stdio transport, session streams); re-review it with the SDK upgrade in stage 08. SDK 1.6.0 ends its session on some invalid client input (unknown request method); the server then exits with code 1.
- Internal HTTP between MCP server and bridge has no peer authentication or encryption (TLS / certificate pinning: stages 09/10).
- Cause of the `library_log` WARN (`Client/Socket`, on disconnect) and a one-time ERROR (`Client`) after first pairing is unknown because library text is not logged; extending the event mapping is optional.
- F1 (07.5, fixed in 07.5d): Compose v5.8.1 recreated the bridge on every `start-bridge` because rootless Podman 4.9 reports the network name as `NetworkID` in its container list (`hasNetworkMismatch`). Remaining limits of the fix: it covers the wrapper only (direct engine commands can still stop, recreate or start containers); the comparison cannot see the static backend IP, sysctls and ulimits of a stopped Podman container (the bridge enforces its bind address before connecting to WhatsApp and lowers `RLIMIT_NOFILE` itself; the networks have IPv6 disabled; see README → *Bridge start*) and does not check health-check timings or fields outside the resolved bridge service; a container whose configuration changed cannot be updated through the wrapper before stage 07.7 (the old `test-0705` container is unchanged and would need such an update only if its configuration differs). Docker untested (07.8).
- F2 (07.6a, fixed in 07.6a.1): the preflight compared only `TOKEN_FILE` paths; two accounts with identical token contents were accepted. Remaining limits: the check covers the accounts of one configuration directory only; a token file changed externally after the check is detected only by the next checked operation (a running bridge keeps its token); with Docker and more than one account the check needs a wrapper that can read every token file (UID 10001), otherwise it denies (untested; a possible blocker for the Docker production release, to be solved in 07.8, see roadmap); accounts with different `RUNTIME` in one directory are refused; Python cannot wipe the tokens from the helper's memory before it exits.
- Token-file and runtime-directory ownership in containers: under rootless Podman with the default user namespace, host-owned files appear as `root` and are refused (verified); `--userns keep-id:uid=10001,gid=10001` works (verified). The Compose deployment provisions host files for the mapped UID 10001 instead (`init-account.sh`). Compose file secrets outside Swarm ignore `uid`/`gid`/`mode` (removed from `compose.yaml`); both `SECRET_MOUNT` variants were verified with Podman (07.4e). The rules are not relaxed for any runtime.
- File-descriptor limit: rootless Podman 4.9 drops `ulimits` of containers created through the Docker-compatible API. Since 07.4f the bridge, its `healthcheck` and the MCP server lower `RLIMIT_NOFILE` themselves (`WHATSAPP_MAX_OPEN_FILES`, default 1024; measured 1024/1024 in bridge, MCP server, regex worker and ffmpeg under rootless Podman). Remaining: `podman-init` (PID 1, not our code) keeps 1048576; the Go runtime raises an inherited lower soft limit to hard-1 before `main`, so an inherited soft limit below the configured value is not preserved (the result never exceeds the configured value or the inherited hard limit). Docker `ulimits`: expected to apply, untested (07.8).
- Podman log rotation ignores `max-file`: the log is truncated at `max-size` (bounded, older lines lost). Docker untested.
- DNS isolation is measured with Podman only; Docker's embedded DNS cannot be disabled per network (Engine ≥ 26.0.0 required, `dns: ["127.0.0.1"]` on MCP); measuring it is a deployment gate (07.8). The backend gateway (rootless netns / host) stays reachable from the MCP container: any service listening there on all addresses is exposed.
- 07.4d test networks `wa-test-0704d-{a,b}-backend` were created by Compose with DNS on and are now refused by the preflight (intended; removal only with approval).
- Session lock (07.4f): the bridge holds `flock(LOCK_EX|LOCK_NB)` on `session.lock` in `WHATSAPP_STORE_DIR` (README → *Session lock*); `compose.sh` keeps its own checks. Limits: cooperative lock (bridges without it — any build before 07.4f — must never run on the same session), a swap of `session.lock` after locking is not detected, no protection against privileged host processes or copied sessions, no lock across hosts, network filesystems untested. Only Linux is supported; other platforms refuse to start.
- Incident 2026-12-28 (07.4f): two Go tests started the real bridge unisolated; because `/dev/null` was taken for a terminal, both connected to WhatsApp and began pairing with synthetic temporary sessions (no device linked, no messages, production session untouched). Fixed: real TTY query (`TCGETS`), isolated test harness, binding rule in §8.
- Upload import (07.4g, README → *Upload import*): heuristic secret detection only; a source changing during the import is detected by size/mtime/ctime/content, not prevented; `SIGKILL` of the helper leaves a private `.import-*.partial` file (never removed by pattern), with the `link` fallback possibly as a second link of the published file (bridge and MCP refuse it); errors after the publication exit 3 (published, not confirmed) — exit 1 never means "no file of that name exists"; `SIGKILL` of the wrapper may let the helper finish; Docker untested and requires running as UID/GID 10001. Accepted limits (07.4g acceptance).
- Upload mount hardening: the upload bind mount has no `nosuid`/`nodev` (Compose cannot set them on binds). A named local Podman volume `o=bind,nosuid,nodev,noexec` applies `nosuid,nodev` but not `noexec` (measured); adopting it would need a fourth volume kind, preflight/init/Compose changes and a migration — decided against for now (no fourth volume kind, no migration), review item of stage 09. Mitigated by `no-new-privileges` and `cap_drop: ALL`.

- D1 (07.6b, remediated in 07.7a.1): the private 07.6b identity audit file persisted salted fingerprints of the JID and LID user parts next to a locally stored salt (recoverable by enumeration). The two fields were removed atomically from all records (device and account-key fingerprints kept unchanged); the audit tooling now compares low-entropy features only within a run (§10). Limits: a logical removal does not guarantee physical erasure (SSD, copy-on-write, snapshots, external copies); the cooperative directory lock does not stop non-cooperating processes of the same user.
- Recovery design findings O2–O8 (07.7a; status after 07.7d): O2 whatsmeow migrates `whatsapp.db` automatically at start — **resolved (07.7d)**: the bridge's read-only schema guard refuses every schema but the supported one before anything is written (restores with another schema are never activated either); residual risk: check and open are separate steps (identity re-check under the same lock; a same-user process ignoring the lock can still swap files); O3 `messages.db` has no schema version — **mitigated for restores** (schema fingerprint of the current bridge, hand-maintained copy guarded by a test), the bridge itself still writes no version; O4 recreating a container discards its engine logs — **resolved for update/rollback (07.7d)**: the old container's logs are exported through a positive field list before its removal, a failed export refuses the replacement (direct engine commands are not covered); O5 the session lock does not cover copies in other volumes or hosts — **partial**: registry, marker and lineage refuse a second connectable copy within one configuration directory and engine, not on other hosts or via direct engine commands; O6 whatsmeow deletes the device store when the server reports the device as removed — **mitigated by procedure**: a restored copy is quarantined and never connected, the original must be retired first, releasing is not implemented (a restored copy must never be connected as the only copy); O7 tools missing on the host — **resolved for the chosen design** (`age` 1.1.1 available; `zstd`/`minisign` not needed: no compression, SSH signatures; no `sqlite3` CLI needed); O8 restarting `unless-stopped` containers after a host restart under rootless Podman needs a restart unit — **open** (unverified under WSL).

- Backup (07.7b, accepted limits, README → *Backup*): offline consistency relies on the wrapper's inventory of this engine and the cooperative session lock (processes outside the engine, pre-07.4f bridges and privileged host processes are not covered); `backup_reader.py` is mounted from the checkout (its SHA-256 is in the manifest, a change between hashing and container start is not detected); the account-file secret check is a heuristic; reader memory/PIDs limits may not apply under cgroups v1; only synthetic data and throwaway keys tested; Docker refused until 07.8; staging leftovers after exit 5 must be removed by hand.
- Restore and registry (07.7c, accepted limits, README → *Restore*, *Session registry*): only this configuration directory and engine are covered (direct engine commands, other configuration directories and hosts are not; a copy restored elsewhere is unknown to the registry); generation S1 partial (uses outside the engine are not seen, no cryptographic session state; restores are `OUTDATED`/`UNKNOWN`, never current; the backup binding refuses (exit 4) when the generation cannot be observed, so a registered backup always says `OBSERVED` and `UNKNOWN` never qualifies a backup); backups of unregistered sessions (manifest format 1, origin `UNREGISTERED`) are stageable but never activatable; the expected `messages.db` schema is a hand-maintained copy (a test fails when the bridge schema changes); the worker files are mounted from the checkout (same hash/start race as the reader); staging volumes and failed restores/activations are never removed automatically (operator cleanup); the identity comparison is optional and sees only accounts of this configuration directory; the paired test accounts are unregistered and therefore refused until their explicit registration (07.7f); only synthetic data and throwaway keys tested; Docker refused until 07.8. The independent container inspection of the acceptance caught 5 of 18 short-lived worker/reader containers (all compliant); the pre-start verification itself is the wrapper's.
- Schema guard, start counter, update and rollback (07.7d, accepted limits, README → *Schema guard and start counter*, *Update and rollback*): the guard's check and the writing open are separate steps (identity re-check under the same session lock; a same-user process that ignores the lock can still swap files); `sqlstore.New` is still used after the guard (it cannot migrate any more because only fresh/supported pass); the start counter is not a security boundary (the same user can rewrite it) and is seen only for 07.7d bridges; backup proofs and deployment records are not signed (a compromised host can forge them); the mandatory backup is not decrypted at update time (its manifest was validated when it was made); the new container is created only by the next `start-bridge`; update/rollback cover the wrapper and this engine only; the log export keeps only positive-listed fields (unknown keys are dropped, a test binds the list to the bridge's log keys); only synthetic data, the fake bridge and throwaway keys tested; Docker refused until 07.8.
- Test hygiene (found in 07.7c, fixed): `deploy/tests/test_tokens.py` did not remove its temporary directories since 07.6a.1 (`run(chmod) or run(rm)` never ran `rm`); 2 262 directories `/tmp/wa-token-test-*` with synthetic tokens were left behind by earlier runs; after approval they were removed one by one (each checked against the fixture structure, identity re-checked immediately before removal, never by wildcard).
- Container images: base images pinned by digest, but Debian packages (ffmpeg) are not, so builds are not bit-for-bit reproducible. Docker Engine/BuildKit builds are untested.
- Image scan findings of the stage 07.3 development images (2026-12-07), open and not assessed: govulncheck (bridge binary) 8; osv-scanner bridge image 16 Debian (`glibc`, `openssl`); MCP image 705 Debian (mostly libraries pulled in by `ffmpeg`) and 35 PyPI. No statement on exploitability or reachability is made. A complete assessment of all container and system-package advisories is mandatory before any production deployment: MCP SDK and HTTP stack in stage 08, all other relevant findings (base images, ffmpeg libraries, Go modules) in stage 09.

Architecture decisions for stage 07 (binding, see README → *Container architecture*): E1 separate backend (internal) and egress (bridge only) networks per account; E2 rootless Podman locally, Docker Engine + a current Docker Compose in production (locally verified client: Compose v5.8.1, the successor of v2), one Compose-spec configuration; E3 ffmpeg in the MCP image; E4 same user locally, dedicated service user in production, agent without Docker daemon access; E5 new pairing in the container (07.5, separately approved), the existing local session is not migrated; E6 bind mount of a dedicated upload directory per account; E7 linux/amd64 now, arm64 with CI (stage 11).

Decisions for stage 07.7 (confirmed after 07.7a, binding; the backup is implemented since 07.7b, restore/registry/quarantine since 07.7c, update/rollback since 07.7d; see README → *Backup, restore, update and recovery*): age only (no GPG fallback, no own cryptography; `age`/`age-keygen` 1.1.1 available locally); Ed25519 SSH signature over the encrypted backup, trusted signer keys kept independently of the backups; public recipient key on the backup host, private restore key separate and offline, host signing key managed separately; offline backups with bridge and relevant MCP processes stopped; scope session + `messages.db` + account configuration + manifest; bridge token not backed up (new unique token on disaster recovery); downloads optional and off by default; upload directories not backed up; no compression; local private backup directory, external copies of complete encrypted backups separately, no direct publication on CIFS; restore only through isolated staging resources, never into volumes with content; session marker + persistent registry + transient identity comparison against duplicate sessions; explicit update with mandatory backup; software rollback and session restore strictly separate; no automatic restore of older WhatsApp session data; no automatic backup deletion; automated backups only after the acceptance.

Binding requirements S1–S11 for 07.7b–07.7f. Status after 07.7d (synthetic acceptance only): S2, S3, S4, S5, S7, S8, S9, S10, S11 **implemented** (S5 since 07.7d for every bridge write path, residual check/open race documented; S8 since 07.7d with backup proofs); S6 **implemented within one configuration directory and engine** (not other hosts or direct engine use); S1 **partial, improved** (registry counter plus the bridge's own start counter; not seen: pre-07.7d bridges, volume copies used elsewhere and copied back, privileged host processes; no cryptographic session state); details in README → *Backup, restore, update and recovery*:
- S1 Session generation: a possibly outdated backup is never classified as current; automatic engine restarts, direct process starts, crashes and unknown states count conservatively; missing or contradictory generations → UNKNOWN / refusal; a generation is no proof of cryptographic session consistency.
- S2 Persistent session registry: survives host restarts (persistent private state directory), atomic updates, `fsync`, private permissions, safe handling of interrupted updates; missing, damaged or contradictory entries are refused; lost identity assignments are never recreated automatically.
- S3 Atomic backup publication: `backups/<account>/<UTC>-<backup-uuid>/{backup.tar.age,backup.tar.age.sig}` is built as a private staging directory and published atomically without overwriting only after encryption, signature, all exit codes and `fsync`; incomplete backups are never shown as restorable; staging leftovers are never deleted automatically.
- S4 Restore plan and manifest: without decryption only outer structure, size and signature are checkable; the file name is not trusted; account assignment, format version and completeness are confirmed only after decryption and manifest validation.
- S5 No unintended migration: re-check schema compatibility immediately before a possible migration (evaluate a guard inside the bridge before the automatic whatsmeow migration); unknown or unsupported schema states are refused; no unintended migration through `start-bridge`.
- S6 Duplicate sessions: explicit, controlled adoption of already paired sessions; missing markers of existing or restored sessions are never recreated automatically; restored copies keep the original instance assignment; concurrent activations serialised and checked; unclear states refused; an active original and a restored copy are never released for connection at the same time in the managed environment; limits towards other hosts, configuration directories and direct engine commands are documented.
- S7 Quarantine after a session restore: persistent quarantine with `SEND_MODE=none`, `CHAT_SYNC_MODE=none`, no MCP tools, no automatic connection; separate approvals for activation and, later, for sending; a change of the account configuration alone cannot lift it; when in doubt a new manual pairing is preferred.
- S8 Backup currency: until S1, S2 and S6 are implemented no backup counts as demonstrably current; the manifest states currency/generation as `UNKNOWN`/`UNVERIFIED` (no made-up generation, no default suggesting currency); such a backup never satisfies the mandatory backup before an update.
- S9 Consistency of all components: session lock held for the whole creation of the plaintext archive stream; relevant MCP processes ended; `messages.db`, account configuration and optional downloads checked for consistency and changes too; unknown or changed states abort without publication; archived bytes must match the manifest hashes.
- S10 Signatures and trust: verification only against independently managed trusted public keys; fixed SSH signature namespace `whatsapp-mcp-backup`; never adopt a public key from a backup; a valid signature proves neither currency nor correctness of a session; a compromised backup host can still sign; key rotation and restore on another host are covered.
- S11 No unencrypted intermediate products: no plaintext tar on disk, in temporary files or in container logs; the backup reader container uses logging driver `none` (verified before start) and no TTY; stdout only the archive stream, stderr only sanitised status; the stream is never shown in a terminal or agent session; all pipeline exit codes checked, any error means no publication; incomplete encrypted staging artefacts are never deleted automatically; restored databases are necessarily plaintext, but only in the private staging/target volumes, never as an archive or temporary file.
