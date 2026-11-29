#!/usr/bin/env bash
# Fetch the Syft baseline (component identification) pinned to the version used in Table 12.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; D="$ROOT/.work/syft"; mkdir -p "$D"
V=1.18.1; SHA=066c251652221e4d44fcc4d115ce3df33a91769da38c830a8533199db2f65aab
[ -x "$D/syft" ] && { echo "syft at $D/syft"; exit 0; }
curl -sSL -o "$D/syft.tgz" "https://github.com/anchore/syft/releases/download/v${V}/syft_${V}_linux_amd64.tar.gz"
echo "$SHA  $D/syft.tgz" | sha256sum -c --quiet || { echo "syft archive checksum mismatch"; exit 1; }
tar -xzf "$D/syft.tgz" -C "$D" syft && rm "$D/syft.tgz" && echo "syft $V at $D/syft"
