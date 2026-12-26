# MacGate Wire Protocol v1

Single Unix domain socket (`AF_UNIX`, `SOCK_STREAM`) gateway for macOS TCC-protected capabilities.

## Paths & Permissions

- Runtime directory: `~/Library/Application Support/mac-gate/` (mode `0700`)
- Socket path: `~/Library/Application Support/mac-gate/gate.sock` (mode `0600`, override with `MAC_GATE_SOCKET`)
- Bearer token file: `~/Library/Application Support/mac-gate/token` (64 hex chars / 32 random bytes, mode `0600`, override with `MAC_GATE_TOKEN`)
- Config file: `~/Library/Application Support/mac-gate/config.json` (mode `0600`)
- Unlinked shm staging dir: `~/Library/Application Support/mac-gate/shm/` (mode `0700`)

## Peer Authentication

On every accepted connection, MacGate calls:

1. `getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &auditToken, &len)` to get the kernel-verified `audit_token_t` (immune to PID reuse).
2. `SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: tokenData], ...)` to inspect the caller's live code signature (`teamID`, `signingID`, `cdHash`) plus `proc_pidpath` for executable path.

Authorisation order:
1. If `isPaused == true`, reject with `code: "paused"`.
2. If caller has a valid code signature whose `teamID` is in `config.allowedTeamIDs`, authorise as `auth_method: "team_id"` (no token required).
3. Else if `config.allowTokenAuth == true` and request `token` matches the `0600` token file (constant-time compare), authorise as `auth_method: "token"`.
4. Else if `config.allowAllLocalUsers == true` and caller `uid == getuid()`, authorise as `auth_method: "local_uid"`.
5. Otherwise reject with `code: "unauthorized"`.

## Framing

### Request (client -> server)

One UTF-8 JSON line terminated by `\n` (max 65,536 bytes):

```json
{"id": 1, "op": "status", "token": "optional-hex", "params": {}}
```

`id` is optional (integer or string, echoed back). `token` is optional when authorised via Team ID. `params` is a JSON object (default `{}`).

### Response (server -> client)

One UTF-8 JSON line terminated by `\n`, sent via `sendmsg` (with optional single `SCM_RIGHTS` FD attached to that `sendmsg` when `has_fd == true`):

```json
{"id": 1, "ok": true, "result": {}, "binary_len": 0, "has_fd": false}
```

Error response:

```json
{"id": 1, "ok": false, "error": {"code": "permission_denied", "message": "..."}, "binary_len": 0, "has_fd": false}
```

Rules:
- When `has_fd == true`, `binary_len` is ALWAYS `0`, and the entire JSON header line (< 4096 bytes) is transmitted in a single `sendmsg` call carrying 1 `SCM_RIGHTS` file descriptor. Clients call `recvmsg` with `CMSG_SPACE(sizeof(int))`.
- When `binary_len > 0`, `has_fd` is ALWAYS `false`, and the server immediately writes exactly `binary_len` raw payload bytes after `\n`.

### Streaming Events (server -> client)

For `camera.stream.start` and `screen.stream.start`:
1. Server sends the initial JSON response line with `has_fd: true`, attaching the shared-memory ring buffer FD via `SCM_RIGHTS`. `result` contains:
   ```json
   {
     "stream_id": "uuid",
     "slots": 4,
     "header_bytes": 4096,
     "slot_bytes": 4194304,
     "total_bytes": 16781312,
     "width": 1280,
     "height": 720,
     "bytes_per_row": 5120,
     "pixel_format": "BGRA"
   }
   ```
2. Client `mmap`s the received FD read-only (`PROT_READ, MAP_SHARED`).
3. For each new frame, server copies pixels into slot `seq % slots`, updates slot metadata in the header, calls `OSMemoryBarrier` / atomic release, and writes one NDJSON event line:
   ```json
   {"event": "frame", "stream_id": "uuid", "seq": 1, "slot": 1, "width": 1280, "height": 720, "bytes_per_row": 5120, "byte_len": 3686400, "ts_ns": 1735250000000000000, "capture_to_ready_us": 140}
   ```
4. Client closes the socket (or sends `{"op": "stream.stop"}`) to stop streaming. Server tears down the capture session when the last subscriber leaves.

## Shared-Memory Ring Buffer Binary Layout (Little-Endian)

Total size = `header_bytes (4096)` + `slots * slot_bytes`.

### Global Header (bytes 0..63)
- `0..7`: `magic` (8 ASCII bytes: `"MGRING01"`)
- `8..11`: `version` (`uint32` = `1`)
- `12..15`: `slots` (`uint32`, e.g. `4`)
- `16..19`: `header_bytes` (`uint32` = `4096`)
- `20..23`: `slot_bytes` (`uint32`, e.g. `4 * 1024 * 1024` or larger for 4K)
- `24..27`: `pixel_format` (`uint32` FourCC `'BGRA'` = `0x42475241`)
- `28..31`: `reserved` (`uint32` = `0`)
- `32..39`: `latest_seq` (`uint64`)
- `40..63`: zero padding

### Per-Slot Metadata Table (bytes 64..4095, 64 bytes per slot, up to 63 slots)
For slot `i`, offset = `64 + i * 64`:
- `+0..7`: `seq` (`uint64`)
- `+8..15`: `ts_ns` (`uint64`, monotonic uptime nanoseconds from `CLOCK_UPTIME_RAW` / `DispatchTime`)
- `+16..19`: `width` (`uint32`)
- `+20..23`: `height` (`uint32`)
- `+24..27`: `bytes_per_row` (`uint32`)
- `+28..31`: `byte_len` (`uint32`)
- `+32..35`: `capture_to_ready_us` (`uint32`)
- `+36..63`: zero padding

### Frame Pixel Data
For slot `i`, offset = `header_bytes + i * slot_bytes`. Contains `height` rows of `bytes_per_row` bytes (`BGRA` 8-bit per channel).

## Operations (v1 + Phase 2)

- `status`: returns daemon info, caller identity (including `token_name`, `granted_scopes`, `allowed_paths`), pause state, login item state, active streams, and permission states (`camera`, `microphone`, `screen_recording`, `accessibility`, `full_disk_access`). Scope: `status` (any authorised caller).
- `camera.list`: lists available video devices (`id`, `name`, `model_id`, `position`). Scope: `camera:snap` (or `camera`).
- `camera.snap`: params `{ "device_id"?: string, "quality"?: number (0.1..1.0, default 0.85) }`. Returns JPEG in binary tail (`binary_len > 0`) and metadata (`width`, `height`, `format: "jpeg"`, `capture_ms`, `device_name`). Scope: `camera:snap` (or `camera`).
- `camera.stream.start`: params `{ "device_id"?: string, "width"?: int, "height"?: int, "fps"?: int }`. Returns `has_fd: true` shm ring buffer + NDJSON frame events. Scope: `camera:stream` (or `camera`).
- `screen.displays`: returns displays (`display_id`, `width`, `height`) and visible windows (`window_id`, `title`, `app_name`, `bundle_id`, `pid`, `frame`). Scope: `screen:snap` (or `screen`).
- `screen.snap`: params `{ "display_id"?: int, "window_id"?: int, "format"?: "png"|"jpeg", "quality"?: number }`. Returns image bytes in binary tail (`binary_len > 0`) and metadata (`width`, `height`, `format`, `capture_ms`). Scope: `screen:snap` (or `screen`).
- `screen.stream.start`: params `{ "display_id"?: int, "width"?: int, "height"?: int, "fps"?: int }`. Returns `has_fd: true` shm ring buffer + NDJSON frame events. Passing `window_id` returns `invalid_params` (only full-display streaming is supported). Scope: `screen:stream` (or `screen`).
- `audio.devices`: lists available audio input devices (`id`, `name`, `channels`). Scope: `audio:mic` (or `audio`).
- `audio.record`: params `{ "source"?: "mic"|"system" (default "mic"), "seconds"?: number (0.2..60, default 3.0), "sample_rate"?: int (8000..48000, default 16000 for mic / 48000 for system) }`. Returns 16-bit PCM WAV bytes in binary tail (`binary_len > 0`) and metadata (`source`, `duration_s`, `sample_rate`, `channels`, `bits_per_sample`, `rms_db`, `peak_db`, `capture_ms`). Scope: `audio:mic` or `audio:system` (or `audio`).
- `ax.focused`: params `{ "max_depth"?: int (default 4), "max_nodes"?: int (default 80) }`. Returns frontmost app, focused window, focused element, and bounded UI tree. Scope: `ax:read` (or `ax`).
- `ax.windows`: params `{ "max_apps"?: int (default 20) }`. Returns visible windows across running apps via AX. Scope: `ax:read` (or `ax`).
- `ax.action`: params `{ "action": "raise"|"press", "pid"?: int, "window_title"?: string, "role"?: string, "title"?: string }`. Performs a safe logged Accessibility action. Scope: `ax:write` (or `ax`).
- `ax.click`: params `{ "x": number, "y": number, "button"?: "left"|"right"|"center" (default "left"), "clicks"?: int (1..3, default 1) }`. Synthesises mouse click via `CGEvent`. Scope: `ax:write` (or `ax`).
- `ax.type`: params `{ "text": string, "delay_ms"?: int (0..100, default 4) }`. Types UTF-8 text via `CGEvent`. Scope: `ax:write` (or `ax`).
- `ax.hotkey`: params `{ "key": string, "modifiers"?: [string] }`. Presses key combo (`cmd`, `ctrl`, `opt`, `shift`). Scope: `ax:write` (or `ax`).
- `automation.run`: params `{ "script": string, "target_app"?: string, "timeout_s"?: number (1..60, default 10) }`. Runs AppleScript via `NSAppleScript` and returns `{output, target_app, duration_ms}`. Scope: `automation`.
- `files.open`: params `{ "path": string, "mode"?: "r"|"rw" (default "r") }`. Returns `has_fd: true` with open file descriptor via `SCM_RIGHTS` and metadata (`path`, `resolved_path`, `size`, `mode`, `is_regular_file`). Write mode requires `config.allowFileWrite == true` and scope `files:write`. Scope: `files:read` or `files:write`, plus `allowed_paths` check if caller has path restrictions.
- `files.read`: params `{ "path": string, "offset"?: int (default 0), "max_bytes"?: int (1..16777216, default 4194304) }`. Returns raw file bytes in binary tail (`binary_len > 0`) and metadata (`path`, `resolved_path`, `size`, `offset`, `bytes_read`, `eof`). Works over remote SSH-forwarded sockets where `SCM_RIGHTS` FDs cannot cross hosts. Scope: `files:read`, plus `allowed_paths` check.
- `files.list`: params `{ "path": string, "limit"?: int (default 200) }`. Lists directory entries (`name`, `is_dir`, `size`, `mtime`). Scope: `files:read`, plus `allowed_paths` check.
- `tokens.list`: Admin-only (`*` scope). Returns `{ "tokens": [ScopedTokenInfo] }`.
- `tokens.create`: Admin-only (`*` scope). Params `{ "name": string, "scopes": [string], "allowed_paths"?: [string] }`. Returns `{ "token": "mgt_...", "info": ScopedTokenInfo }`.
- `tokens.revoke`: Admin-only (`*` scope). Params `{ "name"?: string, "id"?: string }`. Returns `{ "revoked_count": int }`.

## Scoped Token Auth Rules

- Scoped tokens use prefix `mgt_` + 64 random hex chars. Only their SHA-256 hash is stored in `~/Library/Application Support/mac-gate/tokens.json` (`0600`).
- If a request supplies an explicit `token` starting with `mgt_`, MacGate evaluates that scoped token even if the connecting binary is signed with an allowed Team ID (allowing privilege reduction and testing).
- If a request fails a scope or `allowed_paths` check, MacGate returns `error.code = "scope_denied"`.
- Parent scopes match child scopes (`"camera"` allows `"camera:snap"` and `"camera:stream"`, `"screen"` allows `"screen:snap"` and `"screen:stream"`, `"audio"` allows `"audio:mic"` and `"audio:system"`, `"ax"` allows `"ax:read"` and `"ax:write"`, `"files"` allows `"files:read"`, `"*"` allows everything including admin `tokens.*`).


## HTTP / Tailscale Serve Bridge (Phase 3)

Loopback-only HTTP/1.1 adapter (`127.0.0.1:7337` by default, configurable in `config.json` via `enable_http_bridge` and `http_port`), designed to sit behind `tailscale serve --bg --https=9443 http://127.0.0.1:7337`.

### Security Rules
- Binds strictly to `127.0.0.1`.
- Any request carrying an `Origin` header is rejected with `403 Forbidden` (blocks browser CSRF/cross-origin).
- `Host` header must be `127.0.0.1`, `localhost`, or `*.ts.net` (with optional port); anything else returns `403 Forbidden` (blocks DNS rebinding).
- Request body hard limit: 1 MiB (`413 Payload Too Large`).
- Every endpoint except `GET /v1/health` requires `Authorization: Bearer <token>` (scoped `mgt_...` token or root token). Tailscale headers (`Tailscale-User-Login`, `X-Forwarded-For`) are used for audit attribution and WhoIs enrichment, never as a substitute for bearer auth on loopback.

### Endpoints
- `GET /v1/health`: unauthenticated discovery probe returning `200 OK`:
  ```json
  {"ok": true, "service": "mac-gate", "version": "0.2.0", "host_name": "My MacBook Pro"}
  ```
- `GET /v1/status`: authenticated alias for `status` RPC (`Authorization: Bearer <token>`).
- `POST /v1/rpc`: authenticated JSON request `{"op": "...", "params": {...}}`:
  - JSON-only result: `200 OK`, `Content-Type: application/json`, body `{"ok": true, "result": ...}`.
  - Binary result (`camera.snap`, `screen.snap`, `audio.record`, `files.read`): `200 OK`, `Content-Type` matching payload (`image/jpeg`, `image/png`, `audio/wav`, or `application/octet-stream`), header `X-MacGate-Result: <base64-encoded-utf8-json-of-result>`, raw binary response body.
  - Error result: HTTP status `401` (`unauthorized`), `403` (`scope_denied`, `permission_denied`, `forbidden`), `404` (`not_found`), `400` (`invalid_params`, `unknown_op`, `is_directory`), `503` (`paused`), `500` (other), JSON body `{"ok": false, "error": {"code": "...", "message": "..."}}`.
  - Unsupported over HTTP: `camera.stream.start`, `screen.stream.start`, `files.open` (return `400` with `code: "http_unsupported"` directing callers to `camera.snap`, `screen.snap`, or `files.read`).

## Client Discovery Order (`macgate` CLI & MCP)

1. Explicit `--url` / `MAC_GATE_URL` -> HTTPS transport.
2. Explicit `--socket` / `MAC_GATE_SOCKET` -> local Unix domain socket.
3. Local default `~/Library/Application Support/mac-gate/gate.sock` (when present) -> local Unix domain socket.
4. `~/.config/mac-gate/client.json` (`0600`):
   ```json
   {
     "default_node": "macbook",
     "nodes": {
       "macbook": {
         "url": "https://my-mac.tailnet.ts.net:9443",
         "token": "mgt_..."
       }
     }
   }
   ```
   (Also accepts top-level `"url"` + `"token"` shorthand.)
5. Live Tailscale peer discovery (`tailscale status --json` -> probe online peers' `https://<dns>:9443/v1/health`).


## Phase 4 Extensions: App-Scoped, Ephemeral TTL/Uses, Approvals, Audit, Pickers

### Extended `tokens.create` Params
- `name`: string (required)
- `scopes`: `[string]` (required; includes new `"pick"` scope for Powerbox file picker)
- `allowed_paths`: `[string]?` (canonical path prefix restriction for `files.*`)
- `allowed_apps`: `[string]?` (case-insensitive bundle ID or app display name restriction for `screen.*` and `ax.*`; when set, full-display `screen.snap`, `screen.stream.start`, and `automation.run` are denied with `scope_denied`, and `screen.snap` requires a `window_id` owned by an allowed app)
- `ttl_seconds`: `int?` (`1...31536000`, sets `expires_at`)
- `max_uses`: `int?` (`1...1000000`, counts non-`status` / non-`stream.stop` requests atomically; exhausted tokens return `unauthorized`)
- `require_approval`: `[string]?` (scopes requiring interactive `LAContext` Touch ID / Watch / password approval before execution; `status` is exempt, policy/target validation runs before prompting, and denial returns `error.code = "approval_denied"`, HTTP `403`)

### New Operations
- `audit.tail`: Admin-only (`*` scope). Params `{ "limit"?: int (1..500, default 50) }`. Returns `{ "path": string, "entries": [AuditReceipt] }`. Audit receipts are written as redacted JSONL (`0600`) to `~/Library/Application Support/mac-gate/audit.jsonl` (rotated at 5 MiB to `audit.jsonl.1`) and never log raw tokens, frames, typed text, or AppleScript source.
- `pick.file`: Scope `pick` (or `files:read`). Params `{ "prompt"?: string, "allow_multiple"?: bool (default false), "can_choose_directories"?: bool (default false), "open_fd"?: bool (default false) }`. Shows native macOS `NSOpenPanel` (Powerbox) without requiring standing Full Disk Access. Returns `{ "cancelled": bool, "paths": [string] }` (and attaches an `SCM_RIGHTS` FD when `open_fd == true` and exactly 1 regular file is chosen on the local Unix socket).
