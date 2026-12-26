#!/usr/bin/env bash
set -euo pipefail

# Build, optionally notarize/staple, package dist/MacGate-<ver>-macos-arm64.zip,
# compute SHA-256, and render dist/macgate.rb from packaging/macgate.rb.tmpl.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLIST_PATH="$ROOT_DIR/App/Info.plist"
TMPL_PATH="$ROOT_DIR/packaging/macgate.rb.tmpl"
DIST_DIR="$ROOT_DIR/dist"

VERSION=""
NOTARIZE=0

usage() {
    cat <<'EOF'
Usage: package-release.sh [--version SEMVER] [--notarize]

Options:
  --version SEMVER   Override release version (default: CFBundleShortVersionString in App/Info.plist)
  --notarize         Submit MacGate.app to Apple notarytool (requires MACGATE_NOTARY_PROFILE
                     and a valid Developer ID Application signing certificate) and staple ticket
  -h, --help         Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            [[ $# -ge 2 ]] || { echo "ERROR: --version requires a value" >&2; exit 2; }
            VERSION="$2"
            shift 2
            ;;
        --notarize)
            NOTARIZE=1
            shift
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

if [[ -z "$VERSION" ]]; then
    if [[ ! -f "$PLIST_PATH" ]]; then
        echo "ERROR: Missing $PLIST_PATH and no --version supplied" >&2
        exit 1
    fi
    VERSION="$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "$PLIST_PATH")"
fi

if [[ -z "$VERSION" || ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
    echo "ERROR: Invalid semver version: '$VERSION'" >&2
    exit 1
fi

if [[ ! -f "$TMPL_PATH" ]]; then
    echo "ERROR: Missing Homebrew cask template at $TMPL_PATH" >&2
    exit 1
fi

if [[ "$NOTARIZE" -eq 1 ]]; then
    if [[ -z "${MACGATE_NOTARY_PROFILE:-}" ]]; then
        echo "ERROR: --notarize requires MACGATE_NOTARY_PROFILE to be set to a notarytool keychain profile name." >&2
        exit 1
    fi
    if [[ -n "${MACGATE_SIGN_IDENTITY:-}" ]]; then
        if [[ "$MACGATE_SIGN_IDENTITY" != "Developer ID Application:"* ]]; then
            echo "ERROR: --notarize requires a 'Developer ID Application:' signing identity (got '$MACGATE_SIGN_IDENTITY')." >&2
            exit 1
        fi
    else
        if ! security find-identity -v -p codesigning 2>/dev/null | grep -q '"Developer ID Application:'; then
            echo "ERROR: --notarize requires a valid 'Developer ID Application:' certificate in your keychain." >&2
            exit 1
        fi
    fi
fi

echo "==> Building MacGate release artifacts for v$VERSION"
if [[ "$NOTARIZE" -eq 1 ]]; then
    MACGATE_VERSION="$VERSION" MACGATE_TIMESTAMP=1 "$ROOT_DIR/scripts/build-app.sh"
else
    MACGATE_VERSION="$VERSION" "$ROOT_DIR/scripts/build-app.sh"
fi

APP_BUNDLE="$ROOT_DIR/build/MacGate.app"
CLI_BIN="$ROOT_DIR/build/bin/macgate"
if [[ ! -d "$APP_BUNDLE" ]]; then
    echo "ERROR: Expected app bundle at $APP_BUNDLE" >&2
    exit 1
fi
if [[ ! -x "$CLI_BIN" ]]; then
    echo "ERROR: Expected CLI binary at $CLI_BIN" >&2
    exit 1
fi

mkdir -p "$DIST_DIR"
STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/macgate-pkg.XXXXXX")"
SUBMIT_ZIP=""
cleanup() {
    rm -rf "$STAGE_DIR" "$SUBMIT_ZIP"
}
trap cleanup EXIT

ditto "$APP_BUNDLE" "$STAGE_DIR/MacGate.app"
cp "$CLI_BIN" "$STAGE_DIR/macgate"
chmod +x "$STAGE_DIR/macgate"

if [[ "$NOTARIZE" -eq 1 ]]; then
    SUBMIT_ZIP="${STAGE_DIR}.notary.zip"
    echo "==> Creating submission archive containing MacGate.app and macgate"
    ditto -c -k "$STAGE_DIR" "$SUBMIT_ZIP"
    echo "==> Submitting to notarytool (profile: $MACGATE_NOTARY_PROFILE)"
    NOTARY_OUT="$(xcrun notarytool submit "$SUBMIT_ZIP" --keychain-profile "$MACGATE_NOTARY_PROFILE" --wait 2>&1)"
    printf '%s\n' "$NOTARY_OUT"
    if ! printf '%s\n' "$NOTARY_OUT" | grep -qE 'status:[[:space:]]*Accepted'; then
        echo "ERROR: Notarization was not accepted." >&2
        exit 1
    fi
    echo "==> Stapling notarization ticket to MacGate.app"
    xcrun stapler staple "$STAGE_DIR/MacGate.app"
    xcrun stapler validate "$STAGE_DIR/MacGate.app"
    rm -f "$SUBMIT_ZIP"
    SUBMIT_ZIP=""
fi

ARCHIVE_NAME="MacGate-${VERSION}-macos-arm64.zip"
ARCHIVE_PATH="$DIST_DIR/$ARCHIVE_NAME"
SHA_PATH="${ARCHIVE_PATH}.sha256"
CASK_PATH="$DIST_DIR/macgate.rb"

rm -f "$ARCHIVE_PATH" "$SHA_PATH" "$CASK_PATH"

echo "==> Packaging $ARCHIVE_PATH"
(
    cd "$STAGE_DIR"
    ditto -c -k . "$ARCHIVE_PATH"
)

SHA256="$(shasum -a 256 "$ARCHIVE_PATH" | awk '{print $1}')"
printf '%s  %s\n' "$SHA256" "$ARCHIVE_NAME" > "$SHA_PATH"

echo "==> Rendering $CASK_PATH"
python3 - "$TMPL_PATH" "$CASK_PATH" "$VERSION" "$SHA256" <<'PY'
import sys
from pathlib import Path

tmpl_path, out_path, version, sha256 = sys.argv[1:5]
content = Path(tmpl_path).read_text(encoding="utf-8")
rendered = content.replace("{{VERSION}}", version).replace("{{SHA256}}", sha256)
if "{{" in rendered or "}}" in rendered:
    print(f"ERROR: Unsubstituted placeholders remain in {out_path}", file=sys.stderr)
    sys.exit(1)
Path(out_path).write_text(rendered, encoding="utf-8")
PY

echo "==> Release artifacts ready:"
echo "  Archive:  $ARCHIVE_PATH"
echo "  SHA-256:  $SHA_PATH ($SHA256)"
echo "  Homebrew: $CASK_PATH"
