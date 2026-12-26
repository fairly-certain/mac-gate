# MacGate

A single signed macOS menu-bar gateway (`MacGate.app`) that holds macOS privacy (TCC) permissions once and brokers scoped capabilities to your local scripts, CLI tools, AI agents (via dynamic MCP), and Tailscale-connected Linux or macOS machines.

Instead of re-granting Camera, Microphone, Screen Recording, Accessibility, and Full Disk Access every time you recompile a CLI, switch terminals, or run a script over SSH, you grant permissions once to `/Applications/MacGate.app`. Callers authenticate via kernel `LOCAL_PEERTOKEN` code signing (same Team ID, zero tokens) or scoped `mgt_...` tokens.

## Capabilities

- **Camera (`AVFoundation`)**: device listing, JPEG snapshots, and multi-client fan-out live streaming over an unlinked shared-memory ring buffer (`SCM_RIGHTS` + `mmap`, sub-millisecond delivery).
- **Screen and System Audio Recording (`ScreenCaptureKit`)**: display/window listing, PNG/JPEG snapshots, live shared-memory display streams, and stereo system audio WAV capture.
- **Microphone (`AVAudioEngine`)**: input device listing and resampled WAV recording.
- **Accessibility (`AXUIElement` + `CGEvent`)**: frontmost app and bounded UI tree inspection (`ax:read`), window listing, and clicks, text typing, hotkeys, and actions (`ax:write`).
- **Automation (`NSAppleScript`)**: AppleScript execution with `AEDeterminePermissionToAutomateTarget` checks and timeouts.
- **Files (Protected Folders / Full Disk Access)**:
  - `files.open`: passes a live open file descriptor over `SCM_RIGHTS` so local callers read at native disk speed with zero folder permissions of their own.
  - `files.read` and `files.list`: binary read and directory listing over Unix sockets or HTTPS, optionally restricted to canonical `allowed_paths`.
  - `pick.file`: native macOS `NSOpenPanel` Powerbox picker (works without standing Full Disk Access).
- **Scoped, ephemeral, and app-restricted tokens (`tokens.create`)**: per-capability scopes, canonical `allowed_paths`, `allowed_apps` window/AX isolation, `--ttl` expiry, `--uses` caps, and optional Touch ID / `LAContext` interactive approval gates (`--require-approval`).
- **Durable redacted audit receipts (`audit.jsonl`)**: `0600` append-only JSONL with 5 MiB rotation and `macgate audit` / `audit.tail` inspection (never logs raw frames, typed text, AppleScript source, or tokens).
- **Dynamic, self-advertising MCP (`macgate mcp`)**: queries live status on `initialize` and `tools/list`, populates `InitializeResult.instructions` with live granted capabilities and token restrictions, and filters advertised tools to only what is both granted on the Mac and allowed by the caller's scopes.

---

## New User Setup Guide

### Prerequisites (macOS Host)

1. **macOS 15 or newer** (Apple Silicon or Intel).
2. **Xcode** (or Swift 6 toolchain) with a **valid, non-expired Apple signing certificate** (`Developer ID Application` or a free `Apple Development` certificate via Xcode -> Settings -> Accounts).
   - *Why signing matters*: macOS binds TCC grants to a stable code signature and app path. Ad-hoc signing (`codesign -s -`) generates a new identity on every build and wipes your permissions.
3. Optional for remote Linux / cross-machine access: **Tailscale** installed and signed in on both the Mac and remote machine(s).
4. Optional for running Python test suites: [`uv`](https://docs.astral.sh/uv/) and Python 3.12+.

### Step 1: Build, Sign, and Install on macOS

```bash
git clone git@github.com:fairly-certain/mac-gate.git
cd mac-gate
make install
```

`scripts/build-app.sh` automatically detects your first valid, non-expired `Developer ID Application` or `Apple Development` certificate, compiles the Swift release binaries, signs them with Hardened Runtime (and no App Sandbox), and installs:
- `/Applications/MacGate.app`
- `~/.local/bin/macgate`

> **Overrides**:
> - Choose a specific signing certificate: `MACGATE_SIGN_IDENTITY="Apple Development: ..." make install`
> - Keep an existing TCC bundle identifier: `MACGATE_BUNDLE_ID="com.example.mac-gate" make install`
> - Throwaway build without a certificate (TCC grants will reset on rebuild): `MACGATE_ALLOW_ADHOC=1 make build`

Make sure `~/.local/bin` is on your `PATH`.

### Step 2: Launch and Grant Permissions Once

```bash
open /Applications/MacGate.app
```

On first launch, MacGate creates `~/Library/Application Support/mac-gate/` (`0700`) with:
- `gate.sock` (`0600`): local Unix domain socket.
- `config.json` (`0600`): automatically populated with `MacGate.app`'s own Team ID in `allowed_team_ids` so your signed local builds authenticate with zero tokens.
- `token` (`0600`): local root bearer token for unsigned scripts.
- `tokens.json` (`0600`): SHA-256 hashes of any scoped `mgt_...` tokens you mint.

Click the **shield icon (`MacGate`)** in your macOS menu bar and grant the permissions you want MacGate to broker:
1. **Camera**: click **Grant** and approve the macOS prompt.
2. **Microphone**: click **Grant** and approve the macOS prompt.
3. **Screen Recording**: click **Grant** / **Settings**, toggle **MacGate** on (click **Quit & Reopen** if prompted).
4. **Accessibility**: click **Grant** / **Settings**, toggle **MacGate** on.
5. **Full Disk Access**: click **Settings**, add/enable `/Applications/MacGate.app` (reopen if prompted).
6. Toggle **Start at Login** on if you want MacGate to launch automatically after reboots.

Verify from your terminal:

```bash
macgate status
```

All granted permissions should show `granted`, and `auth=team_id` should appear without needing a bearer token.

### Step 3: Wire Into Your AI Agents (Local Mac MCP)

Add `macgate mcp` to any MCP-compatible agent harness (T3 Code, Claude Code, Codex, Cursor, OpenCode):

```json
{
  "mcpServers": {
    "macgate": {
      "command": "/Users/<you>/.local/bin/macgate",
      "args": ["mcp"]
    }
  }
}
```

To restrict an agent to specific permissions (for example, read-only screen and camera snapshots), mint a scoped token and pass `MAC_GATE_TOKEN` in the MCP server's `env`:

```bash
macgate tokens create --name agent-ro --scopes camera:snap,screen:snap,ax:read
```

### Step 4: Remote Machine Setup (Linux / Another Mac via Tailscale)

1. **On the Mac**, expose MacGate's loopback HTTP bridge (`127.0.0.1:7337`) strictly inside your tailnet using `tailscale serve` (pick any free tailnet HTTPS port, `9443` by default):
   ```bash
   tailscale serve --bg --https=9443 http://127.0.0.1:7337
   tailscale serve status
   ```
   Copy your Tailscale HTTPS URL (for example `https://<your-mac>.<tailnet>.ts.net:9443`). It also appears in the `MacGate` menu bar popover with a **Copy URL** button.

2. **On the Mac**, mint a scoped token for the remote machine (avoid granting `files:write` or `*` unless needed):
   ```bash
   macgate tokens create \
     --name linux-box \
     --scopes camera:snap,screen:snap,audio,ax,automation,files:read
   ```
   Copy the returned `mgt_...` plaintext token (it is displayed once; only its SHA-256 hash is stored on disk).

3. **On the remote Linux machine**, install `clients/macgate_universal.py` (zero third-party dependencies, Python 3.10+ stdlib only):
   ```bash
   mkdir -p ~/.local/bin ~/.config/mac-gate
   chmod 700 ~/.config/mac-gate
   cp clients/macgate_universal.py ~/.local/bin/macgate
   chmod 755 ~/.local/bin/macgate
   ```

4. **On the remote Linux machine**, create `~/.config/mac-gate/client.json` (`0600`):
   ```json
   {
     "default_node": "macbook",
     "nodes": {
       "macbook": {
         "url": "https://<your-mac>.<tailnet>.ts.net:9443",
         "token": "mgt_..."
       }
     }
   }
   ```
   ```bash
   chmod 600 ~/.config/mac-gate/client.json
   ```

5. **Verify from Linux**:
   ```bash
   macgate nodes
   macgate status
   macgate screen snap -o /tmp/mac-screen.png
   macgate camera snap -o /tmp/mac-cam.jpg
   ```
   And register `/home/<you>/.local/bin/macgate mcp` in your Linux agent harness. The MCP server will connect over Tailscale HTTPS, inspect the Mac's live permissions, and advertise the available tools and instructions automatically.

> **No Tailscale?** Use the SSH Unix-socket fallback in `scripts/macgate-bridge.sh`:
> ```bash
> MACGATE_SSH_HOST=mac ./scripts/macgate-bridge.sh up
> export MAC_GATE_SOCKET="/tmp/macgate-$USER/gate.sock"
> export MAC_GATE_TOKEN="mgt_..."
> macgate status
> ```

---

## CLI Quick Reference

Identical commands on macOS (`~/.local/bin/macgate`) and Linux (`clients/macgate_universal.py` installed as `~/.local/bin/macgate`):

```bash
macgate nodes
macgate status [--json]
macgate camera list
macgate camera snap -o /tmp/cam.jpg [--device ID] [--quality 0.85]
macgate camera stream --seconds 2 [--fps 30]           # local Mac socket only
macgate screen displays
macgate screen snap -o /tmp/screen.png [--display ID] [--window ID] [--format png|jpeg]
macgate screen stream --seconds 2 [--fps 30]           # local Mac socket only
macgate audio devices
macgate audio record --source mic|system --seconds 2 -o /tmp/out.wav
macgate ax focused [--max-depth 4] [--max-nodes 80]
macgate ax windows [--max-apps 20]
macgate ax click --x 400 --y 300 [--button left|right] [--clicks 1]
macgate ax type "hello" [--delay-ms 4]
macgate ax hotkey c --modifiers cmd
macgate automation run 'tell application "Finder" to get name' --app Finder
macgate files list ~/Desktop
macgate files read ~/Desktop/notes.txt -o /tmp/notes.txt
macgate files open ~/Desktop/notes.txt -o /tmp/notes.txt  # local SCM_RIGHTS FD pass
macgate tokens list
macgate tokens create --name NAME --scopes s1,s2 [--paths ~/Documents] [--apps Safari,Simulator] [--ttl 15m] [--uses 5] [--require-approval ax:write]
macgate tokens revoke --name NAME
macgate audit [--limit 50]
macgate pick file [--prompt "Choose a file"] [--open-fd -o /tmp/picked]
macgate init --check
macgate mcp
```

For ephemeral sandboxes (`somewhere` or remote jobs), `scripts/macgate-sandbox-env.sh` mints a short-lived scoped token, runs your command, and revokes the token automatically on exit:

```bash
./scripts/macgate-sandbox-env.sh --ttl 15m --scopes screen:snap,ax:read --apps Safari --exec <command>
```

For signed release archives and Homebrew cask rendering (`fairly-certain/homebrew-tap`):

```bash
./scripts/package-release.sh --version 0.2.0 [--notarize]
```

Global flags accepted before or after subcommands: `--url`, `--socket`, `--host`, `--token`, `--no-token`, `--json`.

---

## Security Model

- **Local Unix socket (`gate.sock`)**: Lives in a `0700` folder with `0600` socket permissions. Every connecting process is verified by the XNU kernel via `getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)` (`audit_token_t`, immune to PID reuse) and `SecCodeCopyGuestWithAttributes`.
- **Loopback HTTP bridge (`127.0.0.1:7337`)**: Binds strictly to loopback, requires `Authorization: Bearer <token>` on every RPC (never trusts Tailscale headers alone), rejects browser `Origin` headers (`403`) and non-loopback/non-`*.ts.net` `Host` headers (`403`), caps bodies at 1 MiB, and enriches request logs via `tailscale whois`.
- **Scoped tokens**: Prefix `mgt_`, SHA-256 hashed at rest (`tokens.json`, `0600`), enforced per operation and per canonical symlink-resolved `allowed_paths`. Passing an explicit `mgt_` token always narrows privilege even from a Team-ID-signed binary.
- **Instant kill switch**: Click **Pause** in the menu bar to reject all requests immediately with `paused`.

## Development & Verification

```bash
make check   # Swift release compile + Python syntax + shell syntax checks
make build   # Build and sign build/MacGate.app + CLI + test binaries
make test    # Run Phase 1 (including Seatbelt sandbox-exec proof), Phase 2, and Phase 3 suites
```

For full wire framing, shared-memory ring buffer layout, scope matrix, and client discovery rules, see [PROTOCOL.md](PROTOCOL.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
