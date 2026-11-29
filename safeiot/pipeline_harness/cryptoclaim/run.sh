#!/usr/bin/env bash
# CryptoClaim end-to-end run: fresh clone -> results (stages 2-4).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
exec bash "$REPO_ROOT/3_security_analysis/cryptoclaim/scripts/run_all.sh"
