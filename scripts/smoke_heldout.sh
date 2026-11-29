#!/usr/bin/env bash
# End-to-end smoke test of the held-out machinery on the DEVELOPMENT fixture (heldout/TEMPLATE).
# Uses a temporary scenarios directory; never touches heldout/scenarios or heldout/FROZEN.json.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; T="$(mktemp -d)"
mkdir -p "$T/scenarios/fixture" && cp "$ROOT/heldout/TEMPLATE/scenario.json" "$T/scenarios/fixture/"
touch "$T/scenarios/.gitkeep"                       # non-directory entries must be ignored
# Synthetic outcome fixtures (never part of an evaluation): run failure, reconciliation exception, malformed
# scenario file, malformed / schema-invalid / expected-invalid CBOMs, and an expected-invalid CBOM that validates.
python3 - "$T/scenarios" "$ROOT" <<'PY'
import json, pathlib, sys, copy
d, root = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]); sys.path.insert(0, str(root))
from cryptoclaim import cbom
base = json.loads((root / 'heldout/TEMPLATE/scenario.json').read_text())
def put(name, s, doc=None, raw=None):
    (d / name).mkdir(); (d / name / 'scenario.json').write_text(raw if raw is not None else json.dumps(s, indent=1))
    if doc is not None: (d / name / 'cbom.json').write_text(doc if isinstance(doc, str) else json.dumps(doc, indent=1))
good = cbom.build(base['cbom_assets'], base['cbom_scope'], attrs={})
s = copy.deepcopy(base); s['mosquitto_conf'] = {'tls_version': 'not-a-version'}; put('fail_run', s)      # broker cannot start
put('reconcile_fail', copy.deepcopy(base))                                   # reconcile() made to raise in-process below
put('bad_scenario', None, raw='{"labels": {"proto:tls1.2": "SUPPORTED",')    # malformed scenario.json
bad15 = copy.deepcopy(good); bad15['specVersion'] = '1.5'
s = copy.deepcopy(base); s['expect_cbom_invalid'] = True; put('invalid_expected', s, bad15)
badschema = copy.deepcopy(good); badschema['components'][0]['type'] = 'not-a-type'
put('invalid_unexpected', copy.deepcopy(base), badschema)                    # schema fails -> parser must not run
put('malformed_cbom', copy.deepcopy(base), '{"bomFormat": "CycloneDX", ')    # malformed JSON CBOM
s = copy.deepcopy(base); s['expect_cbom_invalid'] = True; put('accepted_invalid', s, good)   # expected invalid, but valid
PY
if python3 "$ROOT/heldout/freeze.py" --scenarios "$T/scenarios" --out "$T/FROZEN.json" 2>"$T/ferr"; then echo "FAIL: freeze accepted a malformed scenario.json"; exit 1; fi
grep -q "not valid JSON" "$T/ferr" && echo "smoke: freeze refuses malformed scenario files"
python3 "$ROOT/heldout/freeze.py" --scenarios "$T/scenarios" --out "$T/FROZEN.json" --allow-invalid-scenarios
python3 - "$ROOT" "$T" <<'PY'
# Run the real runner in-process; only engine.reconcile is wrapped to raise for one scenario (files unchanged, freeze valid).
import sys, pathlib; root, T = sys.argv[1], sys.argv[2]
sys.path.insert(0, root + '/heldout'); import run_heldout
cur = {}
orig_run, orig_rec = run_heldout.run_e2e.run_scenario, run_heldout.engine.reconcile
def run(name, *a, **k):
    cur['n'], cur['in_run'] = name, True
    try: return orig_run(name, *a, **k)
    finally: cur['in_run'] = False
def rec(*a, **k):   # only the runner's own reconciliation step (after run_scenario returned) is made to fail
    if cur.get('n') == 'H_reconcile_fail' and not cur.get('in_run'): raise RuntimeError('injected reconciliation failure (smoke test)')
    return orig_rec(*a, **k)
run_heldout.run_e2e.run_scenario, run_heldout.engine.reconcile = run, rec
sys.argv = ['run_heldout.py', '--scenarios', T + '/scenarios', '--frozen', T + '/FROZEN.json', '--out', T + '/out']
run_heldout.main()
PY
python3 - "$T/out/heldout_results.json" <<'PY'
import json, sys; r = json.load(open(sys.argv[1]))
st = {x['scenario']: x['status'] for x in r['coverage_per_scenario']}
want = {'fixture': 'completed', 'fail_run': 'run_failed', 'reconcile_fail': 'reconcile_failed', 'bad_scenario': 'scenario_invalid',
        'invalid_expected': 'cbom_invalid', 'invalid_unexpected': 'cbom_invalid', 'malformed_cbom': 'cbom_invalid',
        'accepted_invalid': 'invalid_expected_but_accepted'}
assert st == want, st
ca, ee, ec, ic = r['completed_scenario_agreement'], r['end_to_end_agreement'], r['evaluation_completion'], r['invalid_cbom_documents']
inv = {x['scenario']: x for x in ic['records']}
assert inv['invalid_unexpected']['schema_error'] and inv['invalid_unexpected']['parse_error'] is None   # parser not invoked
assert 'JSONDecodeError' in inv['malformed_cbom']['parse_error']
# 5 scenarios meant to be reconciled with known labels (fixture, fail_run, reconcile_fail, invalid_unexpected, malformed_cbom) x 4 labels;
# expected-invalid scenarios (rejected or wrongly accepted) are outside every reconciliation denominator.
assert ca['verdict_scored'] == 4 and ec['verdict_labels_in_benchmark'] == 20 and ee['verdict'].endswith('/20'), (ca, ec, ee)
assert ec['scenarios_with_unknown_label_count'] == 1 and ec['scenarios_completed_or_correctly_rejected'] == 2
assert ic['rejected_as_expected'] == 1 and ic['unexpected_invalid'] == 2 and ic['expected_invalid_but_accepted'] == 1, ic
print("smoke: statuses", st)
print("smoke: completed-scenario agreement", f"{ca['verdict_agree']}/{ca['verdict_scored']}", "| end-to-end", ee['verdict'],
      "| completion", f"{ec['scenarios_completed_or_correctly_rejected']}/{r['scenarios_total']}",
      "| invalid CBOMs", ic['total'], "| expected-invalid accepted", ic['expected_invalid_but_accepted'])
PY
rm -rf "$T/scenarios/fail_run" "$T/scenarios/reconcile_fail" "$T/scenarios/bad_scenario" "$T/scenarios/invalid_expected" "$T/scenarios/invalid_unexpected" "$T/scenarios/malformed_cbom" "$T/scenarios/accepted_invalid"
python3 "$ROOT/heldout/freeze.py" --scenarios "$T/scenarios" --out "$T/FROZEN.json" >/dev/null
echo '{"tampered": true}' > "$T/scenarios/fixture/extra.json"
if python3 "$ROOT/heldout/run_heldout.py" --scenarios "$T/scenarios" --frozen "$T/FROZEN.json" --out "$T/out2" 2>"$T/err"; then echo "FAIL: tampered scenarios accepted"; exit 1; fi
grep -q "freeze manifest mismatch" "$T/err" && echo "smoke: tampered scenario set refused"
rm "$T/scenarios/fixture/extra.json"
if OPENSSL_CONF=/dev/null python3 "$ROOT/heldout/run_heldout.py" --scenarios "$T/scenarios" --frozen "$T/FROZEN.json" --out "$T/out3" 2>"$T/err2"; then echo "FAIL: changed OpenSSL environment accepted"; exit 1; fi
grep -q "openssl" "$T/err2" && echo "smoke: changed OpenSSL environment refused"
