#!/usr/bin/env bash
# Download the Nuclei engine (ProjectDiscovery, MIT) that Open Suite drives as
# an optional extra scan engine alongside ZAP and its own native checks.
#
# Nuclei is run with no user interface, headless, exactly like the ZAP engine:
# Open Suite builds the command line, reads its JSONL output and maps results
# into Open Suite's own issue model. See CREDITS.md for attribution.
#
# Unlike ZAP (a cross-platform jar), nuclei is a native binary, so this script
# detects the machine it runs on and fetches only that platform's build, the
# same way fetch-browser.sh already does for Chromium. The pinned version and
# one sha256 per platform live in tools/versions; updating is: bump
# NUCLEI_VERSION and the hashes there, re-run this on each platform.
#
# A release build embeds the result in the jar (see release.sh), so the
# shipped product never fetches anything at runtime; this script is a
# build-time step only.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
DEST="$DIR/engine/nuclei"
source "$DIR/tools/versions"

VER="${NUCLEI_VERSION}"

case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)
        NAME="nuclei_${VER}_linux_amd64.zip"; SHA="$NUCLEI_SHA256_LINUX_AMD64"; BIN=nuclei ;;
    Darwin-arm64)
        NAME="nuclei_${VER}_macOS_arm64.zip"; SHA="$NUCLEI_SHA256_MACOS_ARM64"; BIN=nuclei ;;
    MINGW*-x86_64|MSYS*-x86_64|CYGWIN*-x86_64)
        NAME="nuclei_${VER}_windows_amd64.zip"; SHA="$NUCLEI_SHA256_WINDOWS_AMD64"; BIN=nuclei.exe ;;
    *) echo "No pinned nuclei build for $(uname -s) $(uname -m)" >&2; exit 1 ;;
esac

URL="https://github.com/projectdiscovery/nuclei/releases/download/v${VER}/${NAME}"

check() { # <file> <expected sha256>
    local got
    got="$( { sha256sum "$1" 2>/dev/null || shasum -a 256 "$1"; } | cut -d' ' -f1)"
    if [ "$got" != "$2" ]; then
        echo "sha256 mismatch for $1:" >&2
        echo "  expected $2 (update the pin in tools/versions?)" >&2
        echo "  got      $got" >&2
        exit 1
    fi
}

echo "Installing pinned nuclei engine v${VER} for $(uname -s)/$(uname -m) (edit tools/versions to change)..."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
echo "Downloading $URL ..."
curl -L --fail -o "$tmp/nuclei.zip" "$URL"
check "$tmp/nuclei.zip" "$SHA"

mkdir -p "$tmp/out"
if command -v unzip >/dev/null 2>&1; then
    unzip -q "$tmp/nuclei.zip" -d "$tmp/out"
elif command -v cygpath >/dev/null 2>&1; then
    powershell -NoProfile -Command "\$ProgressPreference='SilentlyContinue'; Expand-Archive -Force '$(cygpath -w "$tmp/nuclei.zip")' '$(cygpath -w "$tmp/out")'"
else
    python3 -m zipfile -e "$tmp/nuclei.zip" "$tmp/out"
fi

[ -f "$tmp/out/$BIN" ] || { echo "Expected $BIN in the archive, not found" >&2; exit 1; }
rm -rf "$DEST"; mkdir -p "$DEST"
cp "$tmp/out/$BIN" "$DEST/$BIN"
chmod +x "$DEST/$BIN" 2>/dev/null || true
printf '%s' "$VER" > "$DEST/VERSION"

echo "nuclei engine ready: $DEST/$BIN ($VER)"
