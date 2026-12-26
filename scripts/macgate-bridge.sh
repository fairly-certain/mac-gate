#!/usr/bin/env bash
set -euo pipefail

# Cross-machine SSH Unix-socket bridge for MacGate (fallback when not using Tailscale Serve).
# Forwards a local socket (/tmp/macgate-$USER/gate.sock) to the Mac's gate.sock.

MAC_HOST="${MACGATE_SSH_HOST:-mac}"
REMOTE_SOCK="${MACGATE_REMOTE_SOCKET:-}"
LOCAL_DIR="${MACGATE_LOCAL_DIR:-/tmp/macgate-${USER:-$(id -un)}}"
LOCAL_SOCK="$LOCAL_DIR/gate.sock"
CTL_SOCK="$LOCAL_DIR/ssh.ctl"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

usage() {
    cat <<EOF
Usage: $(basename "$0") <up|down|status|test>

Environment overrides:
  MACGATE_SSH_HOST       SSH host alias (default: mac)
  MACGATE_REMOTE_SOCKET  Remote gate.sock path (auto-detected from remote \$HOME if unset)
  MACGATE_LOCAL_DIR      Local socket directory (default: /tmp/macgate-\$USER)
  MAC_GATE_TOKEN         Scoped token used by 'test'
EOF
}

resolve_remote_sock() {
    if [[ -n "$REMOTE_SOCK" ]]; then
        printf '%s\n' "$REMOTE_SOCK"
        return 0
    fi
    ssh "$MAC_HOST" 'printf "%s/Library/Application Support/mac-gate/gate.sock" "$HOME"'
}

is_ctl_alive() {
    [ -S "$CTL_SOCK" ] && ssh -S "$CTL_SOCK" -O check "$MAC_HOST" >/dev/null 2>&1
}

cmd_up() {
    mkdir -p "$LOCAL_DIR"
    chmod 0700 "$LOCAL_DIR"

    if is_ctl_alive && [ -S "$LOCAL_SOCK" ]; then
        echo "MacGate bridge already running ($MAC_HOST)."
        echo "export MAC_GATE_SOCKET=\"$LOCAL_SOCK\""
        return 0
    fi

    local resolved_remote
    resolved_remote="$(resolve_remote_sock)"
    if [[ -z "$resolved_remote" ]]; then
        echo "ERROR: Could not resolve remote gate.sock path on $MAC_HOST" >&2
        return 1
    fi

    rm -f "$LOCAL_SOCK" "$CTL_SOCK"

    ssh -M -S "$CTL_SOCK" -fN \
        -o ExitOnForwardFailure=yes \
        -o ServerAliveInterval=15 \
        -o ServerAliveCountMax=3 \
        -L "$LOCAL_SOCK:$resolved_remote" \
        "$MAC_HOST"

    for _ in $(seq 1 50); do
        if [ -S "$LOCAL_SOCK" ]; then
            chmod 0600 "$LOCAL_SOCK" 2>/dev/null || true
            echo "MacGate bridge up ($MAC_HOST -> $resolved_remote)."
            echo "export MAC_GATE_SOCKET=\"$LOCAL_SOCK\""
            return 0
        fi
        sleep 0.1
    done

    ssh -S "$CTL_SOCK" -O exit "$MAC_HOST" >/dev/null 2>&1 || true
    rm -f "$LOCAL_SOCK" "$CTL_SOCK"
    echo "ERROR: Timed out waiting for local socket $LOCAL_SOCK" >&2
    return 1
}

cmd_down() {
    if [ -S "$CTL_SOCK" ]; then
        ssh -S "$CTL_SOCK" -O exit "$MAC_HOST" >/dev/null 2>&1 || true
    fi
    rm -f "$LOCAL_SOCK" "$CTL_SOCK"
    echo "MacGate bridge stopped."
}

cmd_status() {
    if is_ctl_alive && [ -S "$LOCAL_SOCK" ]; then
        echo "MacGate bridge is UP (host=$MAC_HOST, socket=$LOCAL_SOCK)."
        return 0
    fi
    if is_ctl_alive; then
        echo "MacGate bridge control socket is alive, but $LOCAL_SOCK is missing." >&2
        return 1
    fi
    echo "MacGate bridge is DOWN." >&2
    return 1
}

cmd_test() {
    if [ -z "${MAC_GATE_TOKEN:-}" ]; then
        echo "ERROR: MAC_GATE_TOKEN must be set to run bridge test." >&2
        return 2
    fi
    if ! [ -S "$LOCAL_SOCK" ]; then
        echo "ERROR: Local socket $LOCAL_SOCK does not exist. Run '$(basename "$0") up' first." >&2
        return 1
    fi
    MAC_GATE_SOCKET="$LOCAL_SOCK" python3 "$REPO_ROOT/clients/macgate_universal.py" status
}

action="${1:-}"
case "$action" in
    up) cmd_up ;;
    down) cmd_down ;;
    status) cmd_status ;;
    test) cmd_test ;;
    -h|--help|help|"")
        usage
        [ "$action" = "-h" ] || [ "$action" = "--help" ] || [ "$action" = "help" ]
        ;;
    *)
        echo "ERROR: Unknown subcommand: $action" >&2
        usage >&2
        exit 2
        ;;
esac
