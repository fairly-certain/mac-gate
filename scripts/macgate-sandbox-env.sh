#!/usr/bin/env bash
set -euo pipefail

# Provision a short-lived scoped MacGate token for somewhere sandboxes or
# other ephemeral remote jobs, and optionally revoke it on exit via --exec.

usage() {
    cat <<'EOF'
Usage: macgate-sandbox-env.sh [options] [--exec CMD [ARGS...]]

Options:
  --name NAME            Token name (default: sandbox-<epoch>-<pid>)
  --scopes S1,S2         Comma-separated scopes (default: screen:snap,ax:read)
  --ttl DUR              Token TTL, e.g. 15m, 1h, 300s (default: 15m)
  --uses N               Optional maximum number of non-status calls
  --apps A1,A2           Optional comma-separated allowed app bundle IDs or names
  --paths P1,P2          Optional comma-separated allowed filesystem paths
  --allow-loopback       Fall back to http://127.0.0.1:<port> if Tailscale Serve is not active
  --exec CMD [ARGS...]   Run CMD with MAC_GATE_URL and MAC_GATE_TOKEN exported,
                         then automatically revoke the token when CMD exits
  -h, --help             Show this help message
EOF
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ -n "${MACGATE_BIN:-}" ]]; then
    BIN="$MACGATE_BIN"
elif command -v macgate >/dev/null 2>&1; then
    BIN="$(command -v macgate)"
elif [[ -x "$REPO_ROOT/build/bin/macgate" ]]; then
    BIN="$REPO_ROOT/build/bin/macgate"
else
    echo "ERROR: macgate CLI binary not found. Install macgate, set MACGATE_BIN, or build build/bin/macgate." >&2
    exit 1
fi

NAME="sandbox-$(date +%s)-$$"
SCOPES="screen:snap,ax:read"
TTL="15m"
USES=""
APPS=""
PATHS=""
ALLOW_LOOPBACK=0
EXEC_MODE=0
EXEC_CMD=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --name)
            [[ $# -ge 2 ]] || { echo "ERROR: --name requires a value" >&2; exit 2; }
            NAME="$2"
            shift 2
            ;;
        --scopes)
            [[ $# -ge 2 ]] || { echo "ERROR: --scopes requires a value" >&2; exit 2; }
            SCOPES="$2"
            shift 2
            ;;
        --ttl)
            [[ $# -ge 2 ]] || { echo "ERROR: --ttl requires a duration" >&2; exit 2; }
            TTL="$2"
            shift 2
            ;;
        --uses)
            [[ $# -ge 2 ]] || { echo "ERROR: --uses requires an integer" >&2; exit 2; }
            USES="$2"
            shift 2
            ;;
        --apps)
            [[ $# -ge 2 ]] || { echo "ERROR: --apps requires a comma-separated list" >&2; exit 2; }
            APPS="$2"
            shift 2
            ;;
        --paths)
            [[ $# -ge 2 ]] || { echo "ERROR: --paths requires a comma-separated list" >&2; exit 2; }
            PATHS="$2"
            shift 2
            ;;
        --allow-loopback)
            ALLOW_LOOPBACK=1
            shift
            ;;
        --exec)
            shift
            if [[ $# -eq 0 ]]; then
                echo "ERROR: --exec requires a command" >&2
                exit 2
            fi
            EXEC_MODE=1
            EXEC_CMD=("$@")
            break
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: Unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

STATUS_JSON="$("$BIN" status --json)"
BRIDGE_INFO="$(python3 - "$STATUS_JSON" "$ALLOW_LOOPBACK" <<'PY'
import json
import sys

status = json.loads(sys.argv[1])
allow_loopback = sys.argv[2] == "1"
bridge = status.get("http_bridge") or {}
ts_url = bridge.get("tailscale_url")
port = bridge.get("port") or 7337
enabled = bool(bridge.get("enabled", True))

if isinstance(ts_url, str) and ts_url.strip():
    print(ts_url.strip().rstrip("/"))
elif allow_loopback:
    if not enabled:
        print(f"ERROR: HTTP bridge is disabled in MacGate config (port {port}).", file=sys.stderr)
        sys.exit(1)
    print(f"http://127.0.0.1:{port}")
else:
    print(
        f"ERROR: Tailscale Serve URL is not active (http_bridge.tailscale_url is null). "
        f"Enable it with: tailscale serve --bg --https=9443 http://127.0.0.1:{port} "
        f"(or pass --allow-loopback for local testing).",
        file=sys.stderr,
    )
    sys.exit(1)
PY
)"
GATE_URL="$BRIDGE_INFO"

CREATE_ARGS=(tokens create --json --name "$NAME" --scopes "$SCOPES" --ttl "$TTL")
if [[ -n "$USES" ]]; then
    CREATE_ARGS+=(--uses "$USES")
fi
if [[ -n "$APPS" ]]; then
    CREATE_ARGS+=(--apps "$APPS")
fi
if [[ -n "$PATHS" ]]; then
    CREATE_ARGS+=(--paths "$PATHS")
fi

TOKEN_JSON="$("$BIN" "${CREATE_ARGS[@]}")"
PARSED_TOKEN="$(python3 - "$TOKEN_JSON" <<'PY'
import json
import sys

data = json.loads(sys.argv[1])
token = str(data.get("token") or "")
info = data.get("info") or {}
tok_id = str(info.get("id") or "")
if not token or not tok_id:
    print("ERROR: tokens create response missing token or info.id", file=sys.stderr)
    sys.exit(1)
print(token)
print(tok_id)
PY
)"

GATE_TOKEN="$(printf '%s\n' "$PARSED_TOKEN" | sed -n '1p')"
TOKEN_ID="$(printf '%s\n' "$PARSED_TOKEN" | sed -n '2p')"

shell_quote() {
    python3 -c 'import shlex, sys; print(shlex.quote(sys.argv[1]))' "$1"
}

if [[ "$EXEC_MODE" -eq 0 ]]; then
    printf 'export MAC_GATE_URL=%s\n' "$(shell_quote "$GATE_URL")"
    printf 'export MAC_GATE_TOKEN=%s\n' "$(shell_quote "$GATE_TOKEN")"
    printf '# Revoke when done: %s tokens revoke --id %s\n' "$(shell_quote "$BIN")" "$(shell_quote "$TOKEN_ID")"
    exit 0
fi

REVOKED=0
# shellcheck disable=SC2317,SC2329 # Invoked via EXIT/INT/TERM traps below.
cleanup() {
    if [[ "$REVOKED" -eq 0 && -n "$TOKEN_ID" ]]; then
        REVOKED=1
        if ! "$BIN" tokens revoke --id "$TOKEN_ID" >/dev/null 2>&1; then
            echo "WARNING: failed to revoke ephemeral MacGate token id=$TOKEN_ID" >&2
        fi
    fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

set +e
MAC_GATE_URL="$GATE_URL" MAC_GATE_TOKEN="$GATE_TOKEN" "${EXEC_CMD[@]}"
CHILD_RC=$?
set -e
exit "$CHILD_RC"
