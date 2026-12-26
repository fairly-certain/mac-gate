# Contributing to MacGate

Contributions are welcome. Keep pull requests focused, tested, and aligned with MacGate's security invariants.

## Development workflow

1. Use macOS 15 or newer with Xcode (Swift 6) and Python 3.12+ (`uv` optional for test suites).
2. Run the static and release build check before opening a PR:

   ```bash
   make check
   ```

   This compiles all Swift targets in release mode, byte-compiles all Python clients and test scripts, and syntax-checks every shell script.
3. For changes touching live macOS providers, socket framing, approvals, or tokens, rebuild and run the end-to-end suites against a signed `MacGate.app`:

   ```bash
   make build
   make test
   ```

## Architectural & security guidelines

- **Keep `MacGate.app` out of App Sandbox** (`com.apple.security.app-sandbox = false` in `App/MacGate.entitlements`), because App Sandbox overrides Full Disk Access.
- **Keep Hardened Runtime with Library Validation enabled** (`--options runtime` without `disable-library-validation`) so unprivileged local processes cannot inject libraries into the TCC-holding process.
- **Keep the HTTP bridge loopback-only (`127.0.0.1`)** with mandatory Bearer token authentication, `Origin` rejection (`403`), and `Host` validation (`127.0.0.1`, `localhost`, `*.ts.net`). Never treat Tailscale headers alone as authentication.
- **Keep SwiftPM CLI product named `macgate-cli`** (distinct from `MacGate`) so builds work on case-insensitive APFS volumes.
- **Keep audit logs redacted.** Never write raw bearer tokens (`mgt_...`), pixel frames, audio samples, typed text, or AppleScript source to `audit.jsonl` or UI logs.
- **Never commit personal data.** Do not commit Apple signing identities, Team IDs, tailnet hostnames, real tokens, or local machine paths.
