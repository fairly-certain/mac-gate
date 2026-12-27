# MacGate (`fairly-certain/mac-gate`)

Single signed macOS menu-bar gateway (`MacGate.app`) that holds macOS privacy (TCC) grants once and brokers scoped access to Camera, Microphone, System Audio, Screen Recording, Accessibility, Automation, Powerbox file picker, and Files for local tools, AI agents (MCP), and Tailscale-connected remote machines.

## Repo Layout

- `Sources/MacGateCore/`: Swift 6 core library (`PeerAuth`, `TokenStore`, `ApprovalGate`, `AuditLogger`, `PickerProvider`, `SocketServer`, `HTTPBridgeServer`, `TailscaleHelper`, `ShmRingBuffer`, `CameraProvider`, `ScreenProvider`, `AudioProvider`, `AccessibilityProvider`, `AutomationProvider`, `FilesProvider`, `LoginItemManager`, `GateRouter`).
- `Sources/MacGate/`: SwiftUI `MenuBarExtra` host app (`MacGate.app`).
- `Sources/MacGateCLI/`: Standalone Swift CLI (`macgate-cli` product, installed as `macgate`) with local Unix socket, Tailscale HTTPS, node discovery, `init` doctor, and dynamic MCP stdio server (`macgate mcp`).
- `Sources/DirectVsGateTest/`: Standalone Swift test binary proving direct vs MacGate access (Team-ID auth and Seatbelt `sandbox-exec`).
- `clients/macgate_universal.py`: Zero-dependency Python 3 CLI and dynamic MCP stdio server for Linux and macOS.
- `Tests/MacGateTests/`: Swift Testing unit tests covering Phases 5 and 6 (no live TCC needed).
- `clients/test_*.py` and `scripts/run-tests.sh`: End-to-end verification suites (Phases 1–4).
- `scripts/macgate-sandbox-env.sh`, `scripts/package-release.sh`, `packaging/macgate.rb.tmpl`: Ephemeral sandbox helper and signed/notarised release + Homebrew cask packaging.
- `PROTOCOL.md` & `SECURITY.md`: Wire framing, shared-memory ring buffer binary layout, HTTP bridge security rules, scope policy, approval gates, and threat model.

## Primary Checks

- Build and static checks (no live TCC needed): `make check`
- Assemble and sign `build/MacGate.app` + CLI binaries: `make build`
- Install `/Applications/MacGate.app` and `~/.local/bin/macgate`: `make install`
- Full live end-to-end suite (requires running `MacGate.app` with granted TCC permissions): `make test`

## Critical Constraints

- **Target macOS 26+ (Tahoe)** as the minimum deployment floor across the Swift package, app bundle, and CI.
- **Never enable App Sandbox on `MacGate.app`** (`com.apple.security.app-sandbox` must stay `false`), because App Sandbox overrides Full Disk Access.
- **Keep Hardened Runtime with Library Validation enabled** (`--options runtime` without `disable-library-validation`) so other local processes cannot inject `.dylib`s and inherit TCC grants.
- **Never commit personal signing identities, Team IDs, tailnet domains, or tokens.** `PeerAuthenticator` auto-trusts the running app's own Team ID on first config creation, and `scripts/build-app.sh` auto-detects a valid non-expired signing certificate.
- **Keep SwiftPM CLI product named `macgate-cli`** (distinct from `MacGate`) so builds never collide on case-insensitive APFS volumes.
- **HTTP bridge (`127.0.0.1:7337`) must stay loopback-only** with mandatory Bearer token auth, `Origin` rejection, and `Host` validation. Never trust `Tailscale-User-Login` headers without Bearer authentication on loopback.
