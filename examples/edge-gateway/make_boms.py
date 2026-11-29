#!/usr/bin/env python3
"""Write the example SBOM, CBOM and AI-BOM (CycloneDX 1.6) for the edge-gateway image.

correct/       BOMs that describe the image accurately (from build/ground_truth.json, by construction).
manufacturer/  the same BOMs with realistic mistakes, each listed in manufacturer/SEEDED_ERRORS.md.
All documents are validated against the official CycloneDX 1.6 schema.
"""
import copy, json, pathlib, sys, uuid
HERE = pathlib.Path(__file__).resolve().parent; ROOT = HERE.parents[1]; sys.path.insert(0, str(ROOT))
from cryptoclaim import cbom as cc
GT = json.loads((HERE / 'build/ground_truth.json').read_text())
PURL = {'mosquitto': 'pkg:generic/eclipse/mosquitto@{v}', 'mosquitto-clients': 'pkg:generic/eclipse/mosquitto-clients@{v}',
        'libmosquitto': 'pkg:generic/eclipse/libmosquitto@{v}', 'libssl3t64': 'pkg:deb/ubuntu/libssl3t64@{v}?arch=amd64',
        'libc6': 'pkg:deb/ubuntu/libc6@{v}?arch=amd64', 'onnxruntime': 'pkg:pypi/onnxruntime@{v}'}


def doc(components, deps, name):
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'serialNumber': f'urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, name)}', 'version': 1,
            'metadata': {'timestamp': '2026-11-30T00:00:00Z', 'component': {'type': 'firmware', 'name': 'edge-gateway', 'version': '4.2', 'bom-ref': 'edge-gateway'},
                         'supplier': {'name': 'Example Devices Ltd'}},
            'components': components, 'dependencies': [{'ref': k, 'dependsOn': sorted(v)} for k, v in sorted(deps.items())]}


def sbom():
    comps, deps = [], {}
    for n, c in GT['components'].items():
        x = {'type': 'application' if n in ('mosquitto', 'mosquitto-clients') else 'library', 'bom-ref': n, 'name': n, 'version': c['version'],
             'purl': PURL[n].format(v=c['version']), 'licenses': [{'expression': c['license']}]}
        if c.get('sha256'): x['hashes'] = [{'alg': 'SHA-256', 'content': c['sha256']}]
        comps.append(x)
    for a, bs in GT['dependencies'].items(): deps[a] = set(bs)
    for n in GT['components']: deps.setdefault(n, set())
    return doc(comps, deps, 'sbom')


def aibom():
    comps = [{'type': 'library', 'bom-ref': 'onnxruntime', 'name': 'onnxruntime', 'version': '1.29.0', 'purl': 'pkg:pypi/onnxruntime@1.29.0', 'licenses': [{'license': {'id': 'MIT'}}]}]
    cards = {'sensor_anomaly': ('tabular-regression', 'mlp', 'sensor telemetry anomaly scoring', ['x: float32[1,8]'], ['score: float32[1,1]'], 'Example Devices sensor telemetry 2025'),
             'person_detector': ('image-classification', 'mlp', 'camera person presence', ['x: float32[1,64]'], ['score: float32[1,2]'], 'Example Devices camera frames 2025')}
    deps = {'onnxruntime': set()}
    for n, m in GT['models'].items():
        task, arch, use, ins, outs, ds = cards[n]
        comps.append({'type': 'machine-learning-model', 'bom-ref': f'model:{n}', 'name': n, 'version': '1.0', 'supplier': {'name': 'Example Devices Ltd'},
                      'hashes': [{'alg': 'SHA-256', 'content': m['sha256']}], 'licenses': [{'license': {'id': 'Apache-2.0'}}],
                      'properties': [{'name': 'bomcheck:path', 'value': m['path']}],
                      'modelCard': {'modelParameters': {'task': task, 'architectureFamily': arch,
                                                        'datasets': [{'type': 'dataset', 'name': ds}],
                                                        'inputs': [{'format': i} for i in ins], 'outputs': [{'format': o} for o in outs]},
                                    'considerations': {'useCases': [use]}}})
        deps[f'model:{n}'] = {'onnxruntime'}
    return doc(comps, deps, 'aibom')


def cbom(kind='evidence'):
    base = json.loads((ROOT / f'results/e2e/S1_min12_gcm/cbom_{kind}.json').read_text())   # TLS assets for this configuration
    base['metadata']['component'] = {'type': 'firmware', 'name': 'edge-gateway', 'version': '4.2', 'bom-ref': 'edge-gateway'}
    for k, c in GT['certificates'].items():
        base.setdefault('components', []).append({
            'type': 'cryptographic-asset', 'bom-ref': f'cert:{k}', 'name': f'{k} certificate',
            'hashes': [{'alg': 'SHA-256', 'content': c['sha256']}], 'properties': [{'name': 'bomcheck:path', 'value': c['path']}],
            'cryptoProperties': {'assetType': 'certificate', 'certificateProperties': {
                'notValidAfter': c['not_after'].replace('+00:00', 'Z'), 'certificateFormat': 'X.509'}}})
    return base


def write(d, name, folder):
    err = cc.validate(d)
    if err: sys.exit(f'{folder}/{name}: schema error: {err[:400]}')
    (HERE / folder).mkdir(exist_ok=True); (HERE / folder / name).write_text(json.dumps(d, indent=1) + '\n')


S, A, C = sbom(), aibom(), cbom()
for n, d in (('sbom.json', S), ('aibom.json', A), ('cbom.json', C)): write(d, n, 'correct')
# ---- manufacturer BOMs: realistic mistakes, documented one by one -------------------------------
seeded = []
s = copy.deepcopy(S); comp = {c['name']: c for c in s['components']}
comp['mosquitto']['version'] = '2.0.18'; comp['mosquitto']['purl'] = PURL['mosquitto'].format(v='2.0.18')
comp['mosquitto']['hashes'] = [{'alg': 'SHA-256', 'content': '9f2c' + '0' * 60}]
seeded += [('SBOM', 'INCORRECT_VERSION', 'mosquitto declared 2.0.18, image ships 2.0.20'),
           ('SBOM', 'PROVENANCE_HASH_MISMATCH', 'mosquitto hash is from another build')]
s['components'] = [c for c in s['components'] if c['name'] != 'libc6']; seeded.append(('SBOM', 'MISSING_COMPONENT', 'libc6 omitted'))
del comp['onnxruntime']['licenses']; seeded.append(('SBOM', 'LICENSE_MISSING', 'onnxruntime has no license'))
comp['libmosquitto']['licenses'] = [{'expression': 'MIT'}]; seeded.append(('SBOM', 'LICENSE_MISMATCH', 'libmosquitto declared MIT (is EPL-2.0 OR BSD-3-Clause)'))
s['dependencies'] = [{'ref': d['ref'], 'dependsOn': [x for x in d['dependsOn'] if not (d['ref'] == 'mosquitto' and x == 'libssl3t64') and x != 'libc6']}
                     for d in s['dependencies'] if d['ref'] != 'libc6']
seeded.append(('SBOM', 'UNDECLARED_DEPENDENCY', 'mosquitto -> libssl3t64 edge omitted'))
s['components'].append({'type': 'application', 'bom-ref': 'busybox', 'name': 'busybox', 'version': '1.36.1', 'purl': 'pkg:generic/busybox@1.36.1',
                        'licenses': [{'license': {'id': 'GPL-2.0-only'}}]})
seeded.append(('SBOM', 'NOT_FOUND_IN_IMAGE', 'busybox declared but not shipped (copied from an older product SBOM)'))
a = copy.deepcopy(A)
a['components'] = [c for c in a['components'] if c.get('name') != 'person_detector']; seeded.append(('AIBOM', 'UNDECLARED_MODEL', 'person_detector model not declared'))
a['components'].append({'type': 'framework', 'bom-ref': 'tflite', 'name': 'tensorflow-lite', 'version': '2.14.0', 'purl': 'pkg:generic/tensorflow/tensorflow-lite@2.14.0',
                        'licenses': [{'license': {'id': 'Apache-2.0'}}]})
a['dependencies'] = [{'ref': d['ref'], 'dependsOn': ['tflite'] if d['ref'] == 'model:sensor_anomaly' else d['dependsOn']}
                     for d in a['dependencies'] if d['ref'] != 'model:person_detector'] + [{'ref': 'tflite', 'dependsOn': []}]
seeded.append(('AIBOM', 'INCONSISTENT_RUNTIME', 'sensor_anomaly (ONNX) declared to run on TensorFlow Lite'))
m = next(c for c in a['components'] if c.get('name') == 'sensor_anomaly')
del m['modelCard']['modelParameters']['datasets']; del m['modelCard']['considerations']
seeded.append(('AIBOM', 'MISSING_MODEL_METADATA', 'sensor_anomaly lacks datasets and use cases'))
c = cbom('doc_aware')   # what a careful engineer writes from the documentation (no bulk-cipher entries)
c['components'] = [x for x in c['components'] if x.get('bom-ref') != 'cert:ota']; seeded.append(('CBOM', 'CERT_UNDECLARED', 'OTA signing certificate not declared'))
srv = next(x for x in c['components'] if x.get('bom-ref') == 'cert:server')
srv['cryptoProperties']['certificateProperties']['notValidAfter'] = '2030-12-31T00:00:00Z'; seeded.append(('CBOM', 'CERT_CLAIM_MISMATCH', 'server certificate validity overstated'))
seeded.append(('CBOM', 'CBOM_UNDECLARED', 'documentation-derived CBOM omits AES-256-CBC (session-ticket protection): only live evidence reveals it'))
for n, d in (('sbom.json', s), ('aibom.json', a), ('cbom.json', c)): write(d, n, 'manufacturer')
(HERE / 'manufacturer/SEEDED_ERRORS.md').write_text('# Seeded errors in the manufacturer BOMs\n\n| BOM | Expected finding | Error |\n|---|---|---|\n'
                                                    + '\n'.join(f'| {b} | `{k}` | {e} |' for b, k, e in seeded) + '\n')
json.dump([{'bom': b, 'code': k, 'error': e} for b, k, e in seeded], open(HERE / 'manufacturer/seeded_errors.json', 'w'), indent=1)
print('wrote correct/ and manufacturer/ (', len(seeded), 'seeded errors ); all schema-valid')
