#!/usr/bin/env bash
# Fetch testssl.sh for experiments/testssl_baseline.py, pinned to the exact commit used in the paper (Table 8).
# Needs bash, hexdump (bsdextrautils) and a DNS lookup tool (bind9-host / dnsutils) even for loopback targets.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; D="$ROOT/.work/testssl.sh"
PIN="e921d68e5e748cba438dd600b7e9923a1e1bd316"   # testssl.sh 3.3dev, committed 2026-11-28
if [ ! -d "$D/.git" ]; then
  git init -q "$D"; git -C "$D" remote add origin https://github.com/testssl/testssl.sh.git
fi
if [ "$(git -C "$D" rev-parse HEAD 2>/dev/null || true)" != "$PIN" ]; then
  git -C "$D" fetch -q --depth 1 origin "$PIN" && git -C "$D" checkout -q --detach "$PIN"
fi
[ "$(git -C "$D" rev-parse HEAD)" = "$PIN" ] || { echo "testssl.sh is not at the pinned commit $PIN"; exit 1; }
command -v hexdump >/dev/null || { echo "testssl.sh needs hexdump (apt install bsdextrautils)"; exit 1; }
command -v host >/dev/null || command -v dig >/dev/null || { echo "testssl.sh needs host or dig (apt install bind9-host)"; exit 1; }
echo "testssl.sh at $D (pinned $PIN)"
