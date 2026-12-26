#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SIGN_IDENTITY="${MACGATE_SIGN_IDENTITY:-}"
ALLOW_ADHOC="${MACGATE_ALLOW_ADHOC:-0}"
BUNDLE_ID_OVERRIDE="${MACGATE_BUNDLE_ID:-}"
VERSION_OVERRIDE="${MACGATE_VERSION:-}"
FORCE_TIMESTAMP="${MACGATE_TIMESTAMP:-0}"
INSTALL_TO_APPS="${MACGATE_INSTALL:-0}"
CLI_INSTALL_DIR="${MACGATE_CLI_DIR:-$HOME/.local/bin}"

APP_DIR="$ROOT_DIR/build/MacGate.app"
CONTENTS_DIR="$APP_DIR/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"
RESOURCES_DIR="$CONTENTS_DIR/Resources"

detect_signing_identity() {
    local prefix hash name
    for prefix in "Developer ID Application:" "Apple Development:"; do
        while IFS= read -r line; do
            hash="$(printf '%s\n' "$line" | awk '{print $2}')"
            name="$(printf '%s\n' "$line" | sed -n 's/^[[:space:]]*[0-9]*)[[:space:]]*[0-9A-Fa-f]*[[:space:]]*"\(.*\)"$/\1/p')"
            if [[ -z "$hash" || -z "$name" ]]; then
                continue
            fi
            if [[ "$name" != "$prefix"* ]]; then
                continue
            fi
            if security find-certificate -Z -c "$name" -p 2>/dev/null | openssl x509 -noout -checkend 0 >/dev/null 2>&1; then
                printf '%s\n' "$name"
                return 0
            fi
        done < <(security find-identity -v -p codesigning 2>/dev/null || true)
    done
    return 1
}

if [[ -z "$SIGN_IDENTITY" ]]; then
    if SIGN_IDENTITY="$(detect_signing_identity)"; then
        echo "==> Auto-detected signing identity: $SIGN_IDENTITY"
    elif [[ "$ALLOW_ADHOC" == "1" ]]; then
        SIGN_IDENTITY="-"
        echo "WARNING: Using ad-hoc signing (-). macOS TCC grants will reset on every rebuild." >&2
    else
        cat >&2 <<'EOF'
ERROR: No valid, non-expired Apple code-signing certificate found.

macOS ties TCC permissions (Camera, Screen Recording, Accessibility, Full Disk Access)
to a stable code-signing identity. Ad-hoc signing breaks permissions on every rebuild.

Options:
  1. Sign into Xcode (Settings -> Accounts) to install a free Apple Development certificate,
     then re-run this script.
  2. Specify an identity explicitly:
       MACGATE_SIGN_IDENTITY="Developer ID Application: ..." ./scripts/build-app.sh
  3. For a quick throwaway test without persistent TCC grants:
       MACGATE_ALLOW_ADHOC=1 ./scripts/build-app.sh
EOF
        exit 1
    fi
fi

cd "$ROOT_DIR"

echo "==> Building Swift targets (release)"
swift build -c release

BIN_DIR="$(swift build -c release --show-bin-path)"
MACGATE_BIN="$BIN_DIR/MacGate"
CLI_BIN="$BIN_DIR/macgate-cli"
TEST_BIN="$BIN_DIR/macgate-direct-vs-gate"

if [[ ! -x "$MACGATE_BIN" ]]; then
    echo "ERROR: Expected built binary at $MACGATE_BIN" >&2
    exit 1
fi

echo "==> Assembling $APP_DIR"
rm -rf "$APP_DIR"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"
cp "$MACGATE_BIN" "$MACOS_DIR/MacGate"
cp "$ROOT_DIR/App/Info.plist" "$CONTENTS_DIR/Info.plist"
chmod +x "$MACOS_DIR/MacGate"

if [[ -n "$BUNDLE_ID_OVERRIDE" ]]; then
    /usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier $BUNDLE_ID_OVERRIDE" "$CONTENTS_DIR/Info.plist"
    echo "==> Using overridden CFBundleIdentifier: $BUNDLE_ID_OVERRIDE"
fi

if [[ -n "$VERSION_OVERRIDE" ]]; then
    /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $VERSION_OVERRIDE" "$CONTENTS_DIR/Info.plist"
    echo "==> Using overridden CFBundleShortVersionString: $VERSION_OVERRIDE"
fi

TIMESTAMP_FLAG="--timestamp=none"
if [[ "$SIGN_IDENTITY" == "Developer ID Application:"* || "$FORCE_TIMESTAMP" == "1" ]]; then
    TIMESTAMP_FLAG="--timestamp"
fi

SIGN_ARGS=(--force --deep --entitlements "$ROOT_DIR/App/MacGate.entitlements" "$TIMESTAMP_FLAG" --sign "$SIGN_IDENTITY")
CLI_SIGN_ARGS=(--force "$TIMESTAMP_FLAG" --sign "$SIGN_IDENTITY")
if [[ "$SIGN_IDENTITY" != "-" ]]; then
    SIGN_ARGS=(--force --deep --options runtime --entitlements "$ROOT_DIR/App/MacGate.entitlements" "$TIMESTAMP_FLAG" --sign "$SIGN_IDENTITY")
    CLI_SIGN_ARGS=(--force --options runtime "$TIMESTAMP_FLAG" --sign "$SIGN_IDENTITY")
fi

echo "==> Signing $APP_DIR with '$SIGN_IDENTITY'"
codesign "${SIGN_ARGS[@]}" "$APP_DIR"
codesign --verify --deep --strict --verbose=2 "$APP_DIR"

mkdir -p "$ROOT_DIR/build/bin"

if [[ -x "$CLI_BIN" ]]; then
    cp "$CLI_BIN" "$ROOT_DIR/build/bin/macgate"
    codesign "${CLI_SIGN_ARGS[@]}" "$ROOT_DIR/build/bin/macgate"
    codesign --verify --strict "$ROOT_DIR/build/bin/macgate"
    echo "==> Built and signed CLI at $ROOT_DIR/build/bin/macgate"
fi

if [[ -x "$TEST_BIN" ]]; then
    cp "$TEST_BIN" "$ROOT_DIR/build/bin/macgate-direct-vs-gate-unsigned"
    cp "$TEST_BIN" "$ROOT_DIR/build/bin/macgate-direct-vs-gate-signed"
    codesign --force --sign - "$ROOT_DIR/build/bin/macgate-direct-vs-gate-unsigned"
    codesign "${CLI_SIGN_ARGS[@]}" "$ROOT_DIR/build/bin/macgate-direct-vs-gate-signed"
    echo "==> Prepared test binaries in $ROOT_DIR/build/bin/"
fi

if [[ "$INSTALL_TO_APPS" == "1" ]]; then
    echo "==> Installing to /Applications/MacGate.app"
    rm -rf /Applications/MacGate.app
    ditto "$APP_DIR" /Applications/MacGate.app
    codesign --verify --deep --strict /Applications/MacGate.app
    echo "==> Installed /Applications/MacGate.app"

    if [[ -x "$ROOT_DIR/build/bin/macgate" ]]; then
        mkdir -p "$CLI_INSTALL_DIR"
        cp "$ROOT_DIR/build/bin/macgate" "$CLI_INSTALL_DIR/macgate"
        chmod +x "$CLI_INSTALL_DIR/macgate"
        echo "==> Installed CLI to $CLI_INSTALL_DIR/macgate"
    fi
fi

echo "==> Done: $APP_DIR"
