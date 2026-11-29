#!/usr/bin/env bash
# CryptoClaim v0.7 (CryptoClaim + bomcheck): fresh checkout -> all results. Loopback only; runs synthetic keys only.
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
echo "==> unified BOM verification (bomcheck): unit tests"; python3 -m pytest -q tests/test_bomcheck.py | tail -1
echo "==> edge-gateway image + example BOMs"
if python3 -c "import onnx, onnxruntime, cryptography" 2>/dev/null && command -v mksquashfs >/dev/null; then
  python3 examples/edge-gateway/build_image.py && python3 examples/edge-gateway/make_boms.py
  bash scripts/fetch_syft.sh >/dev/null 2>&1 || echo "syft unavailable: Table 12 baseline skipped"
  SYFT="$ROOT/.work/syft/syft" python3 experiments/bom_eval.py | tail -1
  python3 -m bomcheck verify --image examples/edge-gateway/build/firmware.bin --sbom examples/edge-gateway/manufacturer/sbom.json \
    --cbom examples/edge-gateway/manufacturer/cbom.json --aibom examples/edge-gateway/manufacturer/aibom.json \
    --live-scenario examples/edge-gateway/live_scenario.json --device edge-gateway --now 2026-11-30T00:00:00+00:00 --out out/edge-gateway
else echo "skipped (needs: pip install -r requirements-examples.txt; apt install squashfs-tools)"; fi
echo "==> held-out smoke test";         bash scripts/smoke_heldout.sh | grep smoke
echo "==> tables";                       python3 experiments/make_tables.py >/dev/null && echo "results/TABLES.md written"
