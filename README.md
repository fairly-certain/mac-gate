<p align="center">
  <img src="docs/assets/icon.svg" alt="MacGate icon" width="84" height="84">
</p>

<h1 align="center">MacGate</h1>

<p align="center">
  <strong>Signed macOS TCC permission gateway, scoped CLI &amp; dynamic MCP server, and Tailscale cross-machine bridge.</strong><br>
  Built in Swift 6 · Part of the <a href="https://fairlycertain.dev">Fairly Certain</a> suite.
</p>

<p align="center">
  <a href="https://github.com/fairly-certain/mac-gate/actions/workflows/ci.yml"><img src="https://github.com/fairly-certain/mac-gate/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2B2E33.svg" alt="Licence: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/platform-macOS%2015%2B%20%7C%20Linux%20client-2B2E33.svg" alt="Platform: macOS 15+ | Linux client">
  <img src="https://img.shields.io/badge/swift-6-2B2E33.svg" alt="Swift 6">
</p>

> [!NOTE]
> **Early alpha software.** MacGate is in active development and is currently tailored to the author's own workflows while being made more general. Expect rough edges and breaking changes. Feedback and issues are welcome.

MacGate holds macOS privacy (TCC) permissions once in a single signed menu-bar app (`/Applications/MacGate.app`) and brokers capability-scoped access to your local scripts, CLI tools, AI coding agents, and Tailscale-connected Linux or macOS machines.

Instead of re-granting Camera, Microphone, Screen Recording, Accessibility, and Full Disk Access every time you recompile a CLI, switch terminals, or run a tool over SSH, you grant permissions once to `MacGate.app`. Local binaries signed with your Apple Team ID authenticate automatically via kernel `LOCAL_PEERTOKEN` inspection; unsigned scripts, AI agents, and remote machines use revocable, scoped `mgt_...` tokens.

```mermaid
flowchart LR
    Local["Local CLI & Scripts<br/>(Team ID or mgt_ token)"] -->|"Unix socket (gate.sock)<br/>SCM_RIGHTS FD & shm ring"| Gate["MacGate.app<br/>(Single signed TCC holder)"]
    Agents["AI Agents<br/>(macgate mcp)"] -->|"Dynamic stdio MCP"| Gate
    Remote["Linux / Remote Mac<br/>(macgate_universal.py)"] -->|"Tailscale Serve HTTPS<br/>Bearer mgt_ token"| Gate
    Gate --> Policy["Policy · Scopes · allowed_apps<br/>Touch ID approval · audit.jsonl"]
    Policy --> MacOS["AVFoundation · ScreenCaptureKit<br/>AVAudioEngine · AXUIElement<br/>NSAppleScript · Files · NSOpenPanel"]
```

## Highlights

- **Grant TCC once, reuse everywhere:** One signed, Hardened Runtime menu-bar app holds Camera, Microphone, Screen Recording, Accessibility, Automation, and Full Disk Access so rebuilt binaries and unsigned scripts never trigger repeated permission prompts.
- **Zero-copy local streaming & FD passing:** Camera and screen streams write into an unlinked `mmap` shared-memory ring buffer passed over `SCM_RIGHTS` for sub-millisecond multi-client fan-out; `files.open` passes live open file descriptors so sandboxed local callers read at native disk speed.
- **Scoped, ephemeral, and app-restricted tokens:** Mint `mgt_...` tokens (SHA-256 hashed at rest) with per-capability scopes, canonical `allowed_paths`, `allowed_apps` window/AX isolation, `--ttl` expiry, `--uses` caps, and optional Touch ID / `LAContext` interactive approval gates (`--require-approval`).
- **Dynamic, self-advertising MCP (`macgate mcp`):** Queries live status on `initialize` and `tools/list`, populates `InitializeResult.instructions` with active grants and restrictions, and advertises only tools that are both granted on the Mac and allowed by the caller's token.
- **Cross-machine Tailscale HTTPS bridge:** Loopback HTTP/1.1 bridge (`127.0.0.1:7337`) paired with `tailscale serve` and a zero-dependency Python 3 client (`clients/macgate_universal.py`) brings the identical CLI and MCP experience to Linux machines and ephemeral sandboxes.
- **Redacted audit receipts & instant kill switch:** Every request writes a redacted JSONL receipt to `~/Library/Application Support/mac-gate/audit.jsonl` (`0600`, 5 MiB rotation) without logging frames, typed text, AppleScript source, or secrets. Clicking **Pause** in the menu bar immediately rejects all requests.

## Capabilities

| Capability | Frameworks | Scopes | Local Unix Socket | Tailscale HTTPS |
| :--- | :--- | :--- | :---: | :---: |
| **Camera** | `AVFoundation` | `camera:snap`, `camera:stream` | Snapshots & shm stream | Snapshots |
| **Screen** | `ScreenCaptureKit` | `screen:snap`, `screen:stream` | Snapshots & shm stream | Snapshots |
| **Audio** | `AVAudioEngine`, `ScreenCaptureKit` | `audio:mic`, `audio:system` | Mic & system WAV | Mic & system WAV |
| **Accessibility** | `AXUIElement`, `CGEvent` | `ax:read`, `ax:write` | Tree, windows, input | Tree, windows, input |
| **Automation** | `NSAppleScript` | `automation` | AppleScript w/ timeout | AppleScript w/ timeout |
| **Files** | POSIX / FDA | `files:read`, `files:write` | `SCM_RIGHTS` FD, read, list | Read & list |
| **File Picker** | `NSOpenPanel` (Powerbox) | `pick` | Picker + optional FD | Picker (paths) |
| **Admin** | `TokenStore`, `AuditLogger` | `*` | Tokens & `audit.tail` | Tokens & `audit.tail` |

## Quick Start

### Prerequisites (macOS Host)

1. **macOS 15 (Sequoia) or newer** (Apple Silicon or Intel).
2. **Xcode** (Swift 6 toolchain) with a **valid, non-expired Apple signing certificate** (`Developer ID Application` or a free `Apple Development` certificate via **Xcode -> Settings -> Accounts**).
   - *Why signing matters:* macOS binds TCC grants to a stable code signature and app bundle path. Ad-hoc signing (`codesign -s -`) generates a new identity on every build and wipes your permissions.
3. Optional for remote Linux / cross-machine access: **Tailscale** installed and signed in on both the Mac and remote machine(s).
4. Optional for running Python test suites: [`uv`](https://docs.astral.sh/uv/) and Python 3.12+.

### 1. Build, Sign, and Install on macOS

```bash
git clone https://github.com/fairly-certain/mac-gate.git
cd mac-gate
make install
```

`scripts/build-app.sh` automatically detects your first valid, non-expired `Developer ID Application` or `Apple Development` certificate, compiles the Swift release binaries, signs them with Hardened Runtime (and no App Sandbox), and installs:

- `/Applications/MacGate.app`
- `~/.local/bin/macgate`

Make sure `~/.local/bin` is on your `PATH`.

> **Build overrides**
> - Specific certificate: `MACGATE_SIGN_IDENTITY="Apple Development: ..." make install`
> - Keep an existing TCC bundle ID: `MACGATE_BUNDLE_ID="com.example.mac-gate" make install`
> - Throwaway unsigned/ad-hoc build (TCC resets on rebuild): `MACGATE_ALLOW_ADHOC=1 make build`

### 2. Launch and Grant Permissions Once

```bash
open /Applications/MacGate.app
```

On first launch, MacGate creates `~/Library/Application Support/mac-gate/` (`0700`) with `gate.sock` (`0600`), `config.json` (`0600`, auto-trusting `MacGate.app`'s own Team ID), `token` (`0600`), and `tokens.json` (`0600`).

Click the **shield icon (`MacGate`)** in your macOS menu bar and enable the permissions you want MacGate to broker:

1. **Camera** and **Microphone:** click **Grant** and approve the macOS prompts.
2. **Screen Recording** and **Accessibility:** click **Grant** / **Settings** and toggle **MacGate** on (click **Quit & Reopen** if macOS prompts).
3. **Full Disk Access:** click **Settings** and add `/Applications/MacGate.app`.
4. Toggle **Start at Login** on if you want MacGate running automatically after reboots.

Verify from your terminal:

```bash
macgate init --check
macgate status
```

All granted permissions should show `granted`, and local signed CLI calls authenticate as `auth=team_id` without a bearer token.

### 3. Wire Into AI Agents (Local Mac MCP)

Register `macgate mcp` in any MCP-compatible client (T3 Code, Claude Code, Codex, Cursor, OpenCode):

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

To narrow an agent to specific permissions, paths, apps, or Touch ID approvals, mint a scoped token and pass `MAC_GATE_TOKEN` in the MCP server's `env`:

```bash
macgate tokens create \
  --name agent-ro \
  --scopes camera:snap,screen:snap,ax:read \
  --apps Safari,Simulator \
  --ttl 1h
```

### 4. Remote Machine Setup (Linux or Another Mac via Tailscale)

1. **On the Mac**, expose the loopback HTTP bridge (`127.0.0.1:7337`) strictly inside your tailnet:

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

3. **On the remote Linux machine**, install `clients/macgate_universal.py` (Python 3.10+ stdlib only, zero third-party dependencies):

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

5. **Verify from Linux:**

   ```bash
   macgate nodes
   macgate status
   macgate screen snap -o /tmp/mac-screen.png
   macgate camera snap -o /tmp/mac-cam.jpg
   ```

   Register `/home/<you>/.local/bin/macgate mcp` in your Linux agent harness. The MCP server connects over Tailscale HTTPS, inspects live Mac permissions, and advertises available tools automatically.

<details>
<summary>SSH Unix-socket fallback (without Tailscale)</summary>

```bash
MACGATE_SSH_HOST=mac ./scripts/macgate-bridge.sh up
export MAC_GATE_SOCKET="/tmp/macgate-$USER/gate.sock"
export MAC_GATE_TOKEN="mgt_..."
macgate status
```

</details>

## CLI Quick Reference

Identical commands work on macOS (`~/.local/bin/macgate`) and Linux (`clients/macgate_universal.py` installed as `~/.local/bin/macgate`):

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
macgate pick file [--prompt "Choose a file"] [--open-fd -o /tmp/picked]
macgate tokens list
macgate tokens create --name NAME --scopes s1,s2 [--paths ~/Documents] [--apps Safari,Simulator] [--ttl 15m] [--uses 5] [--require-approval ax:write]
macgate tokens revoke --name NAME
macgate audit [--limit 50]
macgate init --check
macgate mcp
```

Global flags accepted before or after subcommands: `--url`, `--socket`, `--host`, `--token`, `--no-token`, `--json`.

### Ephemeral Sandboxes & Release Packaging

Provision a short-lived scoped token for an ephemeral [Somewhere](https://github.com/fairly-certain/somewhere) sandbox or remote job and revoke it automatically on exit:

```bash
./scripts/macgate-sandbox-env.sh --ttl 15m --scopes screen:snap,ax:read --apps Safari --exec <command>
```

Build a signed (and optionally Apple-notarised) release archive plus a rendered Homebrew cask (`dist/macgate.rb`):

```bash
./scripts/package-release.sh --version 0.2.0 [--notarize]
```

## Security Model

- **Kernel peer identity (`LOCAL_PEERTOKEN`):** Local Unix socket clients are verified via `getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)` (`audit_token_t`, immune to PID reuse) and `SecCodeCopyGuestWithAttributes`.
- **Hardened Runtime with Library Validation:** Blocks `DYLD_INSERT_LIBRARIES` and unsigned code injection into the TCC-holding process. App Sandbox stays disabled so Full Disk Access functions.
- **Loopback-only HTTP bridge (`127.0.0.1:7337`):** Requires `Authorization: Bearer <token>` on every RPC, rejects browser `Origin` headers (`403`) and non-loopback/non-`*.ts.net` `Host` headers (`403`), caps request bodies at 1 MiB, and enriches audit logs via `tailscale whois`.
- **Privilege narrowing & isolation:** Explicit `mgt_...` tokens always narrow privilege even from Team-ID-signed binaries. Tokens with `allowed_apps` restrict window capture and AX access to matching apps and block `automation.run`.
- **Redacted audit log & kill switch:** Every request logs a redacted receipt to `audit.jsonl` (`0600`), and **Pause** in the menu bar immediately denies all calls with `paused`.

See [SECURITY.md](SECURITY.md) for the full threat model and vulnerability reporting, and [PROTOCOL.md](PROTOCOL.md) for the wire protocol, shared-memory ring buffer binary layout, and scope policy.

## Repository Layout

| Path | Role |
| :--- | :--- |
| `Sources/MacGateCore/` | Swift 6 core library (`PeerAuth`, `TokenStore`, `ApprovalGate`, `AuditLogger`, `SocketServer`, `HTTPBridgeServer`, `TailscaleHelper`, `ShmRingBuffer`, capability providers, `GateRouter`) |
| `Sources/MacGate/` | SwiftUI `MenuBarExtra` host app (`MacGate.app`) |
| `Sources/MacGateCLI/` | Native Swift CLI (`macgate-cli`, installed as `macgate`) and dynamic stdio MCP server |
| `Sources/DirectVsGateTest/` | Standalone Swift harness verifying Team-ID auth and Seatbelt `sandbox-exec` isolation |
| `clients/macgate_universal.py` | Zero-dependency Python 3 CLI and dynamic stdio MCP server for Linux and macOS |
| `clients/test_*.py` & `scripts/run-tests.sh` | End-to-end verification suites covering Phases 1–4 |
| `scripts/` & `packaging/` | Build/signing, SSH fallback bridge, sandbox token helper, and release/Homebrew cask packaging |

## Development & Verification

```bash
make check   # Swift release compile + Python syntax + shell syntax checks
make build   # Build and sign build/MacGate.app + CLI + test binaries
make test    # Run Phase 1 (including Seatbelt sandbox-exec proof) through Phase 4 suites
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md). All changes must pass `make check`.

## Licence

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE).
