#!/usr/bin/env bash
# Fetch and build the analysis object: Eclipse Mosquitto 2.0.20 (EPL-2.0/EDL-1.0) against system OpenSSL 3.x.
# Build output is kept out of git (see .gitignore). Requires: git, gcc, make, libssl-dev.
set -euo pipefail
DEST="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.work/mosquitto}"
if [ -x "$DEST/src/mosquitto" ]; then echo "Mosquitto already built at $DEST"; exit 0; fi
mkdir -p "$(dirname "$DEST")"
git clone -q --depth 1 --branch v2.0.20 https://github.com/eclipse-mosquitto/mosquitto.git "$DEST"
make -C "$DEST" -j"$(nproc)" WITH_DOCS=no WITH_CJSON=no WITH_WEBSOCKETS=no WITH_SRV=no >/dev/null
echo "Built $DEST/src/mosquitto ($(sha256sum "$DEST/src/mosquitto" | cut -c1-16)...)"
