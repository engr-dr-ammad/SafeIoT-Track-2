#!/usr/bin/env bash
# CryptoClaim v0.6.4: fresh checkout -> all results. Loopback only; runs synthetic keys only.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$ROOT"
export MOSQUITTO_SRC="${MOSQUITTO_SRC:-$ROOT/.work/mosquitto}"
bash scripts/fetch_build_mosquitto.sh "$MOSQUITTO_SRC"
python3 -m pip install -q -r requirements.txt 2>/dev/null || python3 -m pip install -q --break-system-packages -r requirements.txt
echo "==> monitor tests";                python3 tests/run_monitor_tests.py | tail -1
echo "==> engine/parser/analyser tests";  python3 -m pytest -q tests/test_engine.py tests/test_analyser.py tests/test_probe.py | tail -1
echo "==> Mosquitto end-to-end (S1-S9)"; python3 experiments/run_e2e.py
echo "==> device nonce control";         python3 experiments/run_device.py
echo "==> ticket attribution";           python3 experiments/ticket_attribution.py | tail -2
echo "==> overhead";                     python3 experiments/overhead_micro.py >/dev/null; python3 experiments/overhead_broker.py >/dev/null
echo "==> optional: external baseline (testssl.sh)"
if bash scripts/fetch_testssl.sh; then TESTSSL="$ROOT/.work/testssl.sh/testssl.sh" python3 experiments/testssl_baseline.py | tail -1; else echo "skipped"; fi
echo "==> optional: release/policy change experiment"
if bash scripts/fetch_build_versions.sh; then MOSQ_2020="$MOSQUITTO_SRC" MOSQ_2023="$ROOT/.work/mosquitto-2.0.23" MOSQ_214="$ROOT/.work/mosquitto-2.1.4" python3 experiments/version_change.py | tail -2; else echo "skipped (needs libcjson-dev)"; fi
echo "==> held-out smoke test";         bash scripts/smoke_heldout.sh | grep smoke
echo "==> tables";                       python3 experiments/make_tables.py >/dev/null && echo "results/TABLES.md written"
