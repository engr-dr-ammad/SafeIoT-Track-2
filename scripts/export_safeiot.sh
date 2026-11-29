#!/usr/bin/env bash
# Copy CryptoClaim into a fork of systemsecurity-uiuc/safeiot-supply-chain-pipeline, stage by stage.
# Usage: scripts/export_safeiot.sh <path-to-pipeline-fork>
set -euo pipefail
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; DST="$(cd "$1" && pwd)"
for s in 1_analysis_object 2_preprocess 3_security_analysis 4_analysis_output pipeline_harness; do
  mkdir -p "$DST/$s/cryptoclaim"; cp "$SRC/safeiot/$s/cryptoclaim/"* "$DST/$s/cryptoclaim/"
done
A="$DST/3_security_analysis/cryptoclaim"
cp -r "$SRC/bomcheck" "$SRC/examples" "$SRC/cryptoclaim" "$SRC/docs" "$SRC/monitor" "$SRC/tests" "$SRC/experiments" "$SRC/heldout" "$SRC/scripts" "$SRC/requirements.txt" "$SRC/requirements-examples.txt" "$SRC/LICENSE" "$A/"
rm -rf "$A/examples/edge-gateway/build" "$A/out"   # generated artifacts stay out of the fork
cp "$SRC/experiments/device_client.c" "$SRC/scripts/fetch_build_mosquitto.sh" "$DST/1_analysis_object/cryptoclaim/"
python3 -c "import json,sys; sys.path.insert(0,'$SRC/experiments'); import run_e2e; open('$DST/1_analysis_object/cryptoclaim/scenarios.json','w').write(json.dumps(run_e2e.SCENARIOS,indent=1))"
O="$DST/4_analysis_output/cryptoclaim/example_S1"; mkdir -p "$O"
cp "$SRC/results/e2e/S1_min12_gcm/"{mosquitto.conf,cbom_literal.json,cbom_doc_aware.json,cbom_evidence.json,monitor.log,result.json} "$O/"
cp "$SRC/results/TABLES.md" "$DST/4_analysis_output/cryptoclaim/"
grep -qxF 'results/' "$A/.gitignore" 2>/dev/null || printf '.work/\nresults/\n__pycache__/\n' > "$A/.gitignore"
echo "Exported CryptoClaim into $DST"
