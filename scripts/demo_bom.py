#!/usr/bin/env python3
"""Pitch demo: verify the edge-gateway SBOM, CBOM and AI-BOM against the image and the running broker.
Prints a short summary of a real run (needs build_image.py + make_boms.py and MOSQUITTO_SRC)."""
import json, pathlib, subprocess as sp, sys, tempfile, time
ROOT = pathlib.Path(__file__).resolve().parents[1]; EX = ROOT / 'examples/edge-gateway'
out = pathlib.Path(tempfile.mkdtemp(prefix='bomdemo-'))
cmd = [sys.executable, '-m', 'bomcheck', 'verify', '--image', str(EX / 'build/firmware.bin'), '--sbom', str(EX / 'manufacturer/sbom.json'),
       '--cbom', str(EX / 'manufacturer/cbom.json'), '--aibom', str(EX / 'manufacturer/aibom.json'), '--live-scenario', str(EX / 'live_scenario.json'),
       '--device', 'edge-gateway', '--now', '2026-11-30T00:00:00+00:00', '--out', str(out)]
t = time.time(); sp.run(cmd, cwd=ROOT, check=True, capture_output=True); dt = time.time() - t
r = json.loads((out / 'report.json').read_text()); e = r['evidence']; cc = r.get('cryptoclaim', {})
print('$ python3 -m bomcheck verify --image firmware.bin --sbom --cbom --aibom --live-scenario')
print(f"image:    {' -> '.join(r['extraction']['steps'])}")
print(f"evidence: {len(e['components'])} components, {len(e['edges'])} dependency edges, {len(r.get('certificates', []))} certificates, "
      f"{len(e['models'])} AI models, {len(e['runtimes'])} AI runtime")
print(f"live:     {cc.get('probes')} TLS probes + monitor; same binary as image: {cc.get('same_binary_as_image')}")
for b in ('SBOM', 'CBOM', 'AIBOM'):
    print(f"{b:6}    {r['summary'].get(b + ':CONFIRMED', 0)} confirmed   {r['summary'].get(b + ':UNVERIFIED', 0)} unverified")
seeded = json.loads((EX / 'manufacturer/seeded_errors.json').read_text())
found = {f['code'] for f in r['findings'] if f['status'] in ('CONFIRMED', 'UNVERIFIED')}
print(f"seeded manufacturer errors reported: {sum(s['code'] in found for s in seeded)}/{len(seeded)}   ({dt:.1f} s)")
