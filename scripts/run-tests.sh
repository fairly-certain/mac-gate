#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SOCKET_PATH="${MAC_GATE_SOCKET:-$HOME/Library/Application Support/mac-gate/gate.sock}"
TOKEN_PATH="${HOME}/Library/Application Support/mac-gate/token"
OUT_DIR="$ROOT_DIR/build/test-outputs"
PROTECTED_DIR="$ROOT_DIR/build/sandbox-protected"
TEST_FILE="$PROTECTED_DIR/secret.txt"
SANDBOX_PROFILE=""

cleanup() {
    if [[ -n "$SANDBOX_PROFILE" && -f "$SANDBOX_PROFILE" ]]; then
        rm -f "$SANDBOX_PROFILE"
    fi
    rm -f "$TEST_FILE"
}
trap cleanup EXIT

if [[ ! -S "$SOCKET_PATH" ]]; then
    echo "ERROR: MacGate socket not found at $SOCKET_PATH" >&2
    echo "Build and launch MacGate.app first:" >&2
    echo "  ./scripts/build-app.sh && open ./build/MacGate.app" >&2
    exit 1
fi

mkdir -p "$OUT_DIR" "$PROTECTED_DIR"
printf "MacGate protected payload created at %s (pid=%s)\n" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$$" > "$TEST_FILE"

echo "==> [1/4] Test 1: Unsigned Python camera & screen capture"
uv run --project "$ROOT_DIR/clients" python "$ROOT_DIR/clients/test_camera_and_screen.py" \
    --out-dir "$OUT_DIR" \
    --socket "$SOCKET_PATH"

echo ""
echo "==> [2/4] Test 2: Unsigned Python Accessibility & FD-passed files"
uv run --project "$ROOT_DIR/clients" python "$ROOT_DIR/clients/test_ax_and_files.py" \
    --file "$TEST_FILE" \
    --socket "$SOCKET_PATH"

SIGNED_BIN="$ROOT_DIR/build/bin/macgate-direct-vs-gate-signed"
UNSIGNED_BIN="$ROOT_DIR/build/bin/macgate-direct-vs-gate-unsigned"

if [[ ! -x "$SIGNED_BIN" || ! -x "$UNSIGNED_BIN" ]]; then
    echo "ERROR: Missing test binaries in $ROOT_DIR/build/bin/" >&2
    echo "Run ./scripts/build-app.sh first." >&2
    exit 1
fi

echo ""
echo "==> [3/4] Test 3a: Signed Swift binary with --no-token (LOCAL_PEERTOKEN Team-ID auth)"
"$SIGNED_BIN" \
    --socket "$SOCKET_PATH" \
    --file "$TEST_FILE" \
    --no-token \
    --expect-auth-method team_id

echo ""
echo "==> [4/4] Test 3b: Unsigned Swift binary inside Seatbelt sandbox (kernel denies direct file/camera)"
if ! command -v sandbox-exec >/dev/null 2>&1; then
    echo "ERROR: sandbox-exec not found on this host" >&2
    exit 1
fi

PROTECTED_REAL="$(cd "$PROTECTED_DIR" && pwd -P)"
SOCKET_DIR_REAL="$(cd "$(dirname "$SOCKET_PATH")" && pwd -P)"
SOCKET_REAL="$SOCKET_DIR_REAL/$(basename "$SOCKET_PATH")"
SANDBOX_PROFILE="$(mktemp "$ROOT_DIR/build/macgate-test.XXXXXX.sb")"

cat > "$SANDBOX_PROFILE" <<EOF
(version 1)
(allow default)
(deny file-read* (subpath "$PROTECTED_REAL"))
(deny device-camera)
(allow network-outbound (local unix-socket (path-literal "$SOCKET_REAL")))
(allow file-read* (literal "$TOKEN_PATH"))
EOF

sandbox-exec -f "$SANDBOX_PROFILE" "$UNSIGNED_BIN" \
    --socket "$SOCKET_PATH" \
    --file "$TEST_FILE" \
    --expect-direct-file-denied \
    --expect-auth-method token

echo ""
echo "ALL TESTS PASSED. Outputs saved in $OUT_DIR"
