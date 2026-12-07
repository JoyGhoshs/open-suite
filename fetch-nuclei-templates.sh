#!/usr/bin/env bash
# Download the Nuclei community template corpus (ProjectDiscovery, MIT) that
# the bundled nuclei engine (fetch-nuclei.sh) scans with.
#
# Plain YAML data, not a binary, so there is exactly one archive and one
# sha256 for every platform. The project does not publish the corpus as a
# release asset; its own checksums.txt pins the sha256 of GitHub's generated
# source archive for the tag, which is what this script fetches and verifies
# against the same pin recorded in tools/versions.
#
# A release build embeds the result in the jar (see release.sh), so the
# shipped product never fetches anything at runtime; this script is a
# build-time step only.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
DEST="$DIR/engine/nuclei-templates"
source "$DIR/tools/versions"

VER="${NUCLEI_TEMPLATES_VERSION}"
URL="https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${VER}.tar.gz"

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

echo "Installing pinned nuclei-templates v${VER} (edit tools/versions to change)..."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
echo "Downloading $URL ..."
curl -L --fail -o "$tmp/templates.tar.gz" "$URL"
check "$tmp/templates.tar.gz" "$NUCLEI_TEMPLATES_SHA256"

rm -rf "$DEST"; mkdir -p "$DEST"
tar xzf "$tmp/templates.tar.gz" -C "$DEST" --strip-components=1

COUNT="$(find "$DEST" -name '*.yaml' -o -name '*.yml' | wc -l | tr -d ' ')"
echo "nuclei-templates ready: $DEST ($COUNT templates)"
