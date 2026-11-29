#!/usr/bin/env bash
# Build the additional Mosquitto releases used by experiments/version_change.py (2.0.23, 2.1.4).
# 2.1.x requires libcjson-dev. Output under .work/ (gitignored).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
for v in 2.0.23 2.1.4; do
  D="$ROOT/.work/mosquitto-$v"
  [ -x "$D/src/mosquitto" ] && { echo "Mosquitto $v already built"; continue; }
  git clone -q --depth 1 --branch "v$v" https://github.com/eclipse-mosquitto/mosquitto.git "$D"
  if [[ $v == 2.0.* ]]; then make -C "$D" -j"$(nproc)" WITH_DOCS=no WITH_CJSON=no WITH_WEBSOCKETS=no WITH_SRV=no >/dev/null
  else make -C "$D" -j"$(nproc)" WITH_DOCS=no WITH_WEBSOCKETS=no WITH_SRV=no WITH_SQLITE=no WITH_EDITLINE=no WITH_HTTP_API=no WITH_GMOCK=no WITH_SYSTEMD=no >/dev/null; fi
  echo "Built Mosquitto $v"
done
