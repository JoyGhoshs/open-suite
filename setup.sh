#!/usr/bin/env bash
# Fetch every build-time dependency Open Suite needs, in one command, each
# step skipped if it is already present and verified.
#
# Run this once after cloning, then build.sh / release.sh / the per-OS
# package-*.sh script for your machine. The JDK fetched here is a build tool
# only; release.sh embeds the scan engines (ZAP, nuclei) and the template
# corpus into the jar, so the built artifact itself fetches nothing at runtime.
#
# The browser (fetch-browser.sh) is deliberately NOT part of this: it is
# ~680 MB and optional (only needed for JavaScript-rendered crawling), and the
# app offers to fetch it itself the first time it is needed, in-app.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"
source "$DIR/tools/versions"

step() { echo; echo "== $1 =="; }

step "Java runtime"
if [ -x "$DIR/jdk/bin/javac" ]; then
    echo "jdk/ already present, skipping (./fetch-jdk.sh to re-fetch)"
else
    ./fetch-jdk.sh
fi

step "ZAP scan engine"
if ls "$DIR"/engine/zap-*.jar >/dev/null 2>&1; then
    echo "engine/ already present, skipping (./fetch-zap.sh to re-fetch)"
else
    ./fetch-zap.sh
fi

step "Nuclei scan engine"
if [ -f "$DIR/engine/nuclei/VERSION" ] && [ "$(cat "$DIR/engine/nuclei/VERSION")" = "$NUCLEI_VERSION" ]; then
    echo "engine/nuclei/ already at v${NUCLEI_VERSION}, skipping (./fetch-nuclei.sh to re-fetch)"
else
    ./fetch-nuclei.sh
fi

step "Nuclei templates"
if [ -d "$DIR/engine/nuclei-templates" ] && [ -n "$(ls -A "$DIR/engine/nuclei-templates" 2>/dev/null)" ]; then
    echo "engine/nuclei-templates/ already present, skipping (./fetch-nuclei-templates.sh to re-fetch)"
else
    ./fetch-nuclei-templates.sh
fi

echo
echo "Setup complete. Build with ./build.sh (dev) or ./release.sh (self-contained jar),"
echo "or the package-*.sh script for your OS."
