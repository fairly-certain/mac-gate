# Security Policy

MacGate holds sensitive macOS privacy (TCC) grants in one signed menu-bar process (`MacGate.app`) and brokers capability-scoped access to authorised callers. Security boundaries are core to the design.

## Trust Model & Boundaries

- **Single signed TCC holder:** `MacGate.app` runs with Hardened Runtime and Library Validation enabled (`--options runtime`, no `disable-library-validation`) to block `DYLD_INSERT_LIBRARIES` and unsigned library injection. App Sandbox is intentionally disabled so Full Disk Access can function.
- **Local Unix socket (`~/Library/Application Support/mac-gate/gate.sock`):** Created inside a `0700` directory with `0600` socket permissions. Every connecting peer is identified via the kernel `LOCAL_PEERTOKEN` (`audit_token_t`, immune to PID reuse) and verified with `SecCodeCopyGuestWithAttributes`.
- **Loopback HTTP bridge (`127.0.0.1:7337`):** Binds strictly to loopback for use behind `tailscale serve`. Every RPC requires `Authorization: Bearer <token>`. Requests carrying an `Origin` header are rejected (`403`), `Host` headers outside `127.0.0.1`, `localhost`, or `*.ts.net` are rejected (`403`), and request bodies are capped at 1 MiB.
- **Scoped, expiring, and app-restricted tokens:** Scoped tokens (`mgt_...`) are stored at rest only as SHA-256 hashes in `tokens.json` (`0600`). Tokens can be constrained by scope, canonical symlink-resolved `allowed_paths`, `allowed_apps` (which also blocks `automation.run` and full-display capture), `ttl_seconds`, `max_uses`, and interactive Touch ID / password approvals (`require_approval`). Passing an explicit `mgt_...` token always narrows privilege, even from a Team-ID-signed binary.
- **Kill switch & audit trail:** Clicking **Pause** in the menu bar immediately rejects all requests with `paused`. Every request emits a redacted receipt to `~/Library/Application Support/mac-gate/audit.jsonl` (`0600`, rotated at 5 MiB).

## Reporting a Vulnerability

Please report suspected security issues privately using GitHub's **Report a vulnerability** button in the **Security** tab of `fairly-certain/mac-gate` rather than opening a public issue.

Include:
- macOS version and architecture
- The transport or capability affected (Unix socket, HTTP bridge, MCP, scoped token policy, or signing)
- Minimal reproduction steps and expected vs observed behaviour
