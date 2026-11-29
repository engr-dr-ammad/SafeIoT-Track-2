#!/usr/bin/env python3
"""Evaluation of the unified BOM verification (bomcheck) on the edge-gateway image.

Ground truth is known by construction (examples/edge-gateway/build/ground_truth.json): we built
the image. Three parts:

A. Seeded-defect evaluation: one mutation at a time is applied to the CORRECT SBOM / AI-BOM /
   CBOM (certificate claims); each mutation has an a-priori expected finding code and subject.
   A mutation is detected if that finding appears; any other new declaration-level finding is a
   side effect (false positive). The unmutated correct BOMs give the false-positive baseline.
B. Robustness and limitations: the same correct BOMs against image variants (tarball, stripped
   binaries, no package database or docs, an added proprietary binary, an encrypted image).
C. Baselines: Syft (component identification) on the same root filesystem, and naive
   version-only vulnerability matching versus range + distributor-backport evidence.

Writes results/bom_eval/summary.json. Live CBOM checks are evaluated separately (CryptoClaim
Tables 1-9); this script covers the static SBOM, AI-BOM and certificate verification.
"""
import collections, copy, json, os, pathlib, random, shutil, subprocess as sp, sys, tempfile, time
ROOT = pathlib.Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT))
from bomcheck import aibom, cdx, certs, evidence, extract, sbom, vuln
import datetime as dt

EX = ROOT / 'examples/edge-gateway'; B = EX / 'build'
NOW = dt.datetime(2026, 11, 30, tzinfo=dt.timezone.utc)
GT = json.loads((B / 'ground_truth.json').read_text())
SYFT = pathlib.Path(os.environ.get('SYFT', str(ROOT.parent / 'bom/tools/syft')))
OUT = ROOT / 'results/bom_eval'


def evidence_of(image):
    root = pathlib.Path(tempfile.mkdtemp(prefix='bomeval-')) / 'r'
    rec = extract.unpack(image, root)
    ev = evidence.collect(root) if rec['status'] == 'extracted' else None
    return rec, ev, root


def verify(ev, root, S, A, C):
    f = []
    if ev is None: return f
    f += sbom.verify(S, ev); f += aibom.verify(A, ev); f += certs.verify(ev, root, C, now=NOW)[0]
    return f


DECL = {'INCORRECT_VERSION', 'MISSING_COMPONENT', 'UNDECLARED_DEPENDENCY', 'LICENSE_MISSING', 'LICENSE_MISMATCH', 'PROVENANCE_HASH_MISMATCH',
        'NOT_FOUND_IN_IMAGE', 'UNDECLARED_MODEL', 'MISSING_MODEL_METADATA', 'MODEL_HASH_MISMATCH', 'MODEL_NOT_FOUND', 'INCONSISTENT_RUNTIME',
        'CERT_UNDECLARED', 'CERT_CLAIM_MISMATCH', 'CBOM_UNVERIFIED', 'UNIDENTIFIED_BINARY', 'VERSION_UNVERIFIABLE'}
key = lambda f: (f['code'], f['subject'], f['status'])


def comp(doc, name): return next(c for c in doc['components'] if c.get('name') == name)


def mutations(S, A, C):
    """yield (class, operator, target, mutated (S, A, C), expected code, expected subject substring)."""
    for n in GT['components']:
        s = copy.deepcopy(S); s['components'] = [c for c in s['components'] if c['name'] != n]
        s['dependencies'] = [{'ref': d['ref'], 'dependsOn': [x for x in d['dependsOn'] if x != n]} for d in s['dependencies'] if d['ref'] != n]
        yield 'missing software component', 'drop_component', n, (s, A, C), 'MISSING_COMPONENT', n
        s = copy.deepcopy(S); comp(s, n)['version'] = '9.9.9'
        yield 'incorrect component version', 'wrong_version', n, (s, A, C), 'INCORRECT_VERSION', n
        s = copy.deepcopy(S); del comp(s, n)['licenses']
        yield 'wrong or missing license', 'drop_license', n, (s, A, C), 'LICENSE_MISSING', n
        s = copy.deepcopy(S); comp(s, n)['licenses'] = [{'license': {'id': 'GPL-3.0-only'}}]
        yield 'wrong or missing license', 'wrong_license', n, (s, A, C), 'LICENSE_MISMATCH', n
    for a, bs in GT['dependencies'].items():
        for b in bs:
            s = copy.deepcopy(S)
            s['dependencies'] = [{'ref': d['ref'], 'dependsOn': [x for x in d['dependsOn'] if not (d['ref'] == a and x == b)]} for d in s['dependencies']]
            yield 'undeclared dependency', 'drop_edge', f'{a}->{b}', (s, A, C), 'UNDECLARED_DEPENDENCY', f'{a} -> {b}'
    s = copy.deepcopy(S); comp(s, 'mosquitto')['hashes'] = [{'alg': 'SHA-256', 'content': 'ab' * 32}]
    yield 'unverifiable provenance claim', 'wrong_hash', 'mosquitto', (s, A, C), 'PROVENANCE_HASH_MISMATCH', 'mosquitto'
    s = copy.deepcopy(S); s['components'].append({'type': 'library', 'bom-ref': 'zlib', 'name': 'zlib', 'version': '1.3.1', 'licenses': [{'license': {'id': 'Zlib'}}]})
    yield 'unverifiable provenance claim', 'phantom_component', 'zlib', (s, A, C), 'NOT_FOUND_IN_IMAGE', 'zlib'
    for m in GT['models']:
        a = copy.deepcopy(A); a['components'] = [c for c in a['components'] if c.get('name') != m]
        a['dependencies'] = [d for d in a['dependencies'] if d['ref'] != f'model:{m}']
        yield 'missing AI model metadata', 'drop_model', m, (S, a, C), 'UNDECLARED_MODEL', GT['models'][m]['path']
        a = copy.deepcopy(A); a['components'].append({'type': 'framework', 'bom-ref': 'tflite', 'name': 'tensorflow-lite', 'version': '2.14.0'})
        a['dependencies'] = [{'ref': d['ref'], 'dependsOn': ['tflite'] if d['ref'] == f'model:{m}' else d['dependsOn']} for d in a['dependencies']]
        yield 'inconsistent AI model/runtime dependency', 'wrong_runtime', m, (S, a, C), 'INCONSISTENT_RUNTIME', m
        a = copy.deepcopy(A); comp(a, m)['hashes'] = [{'alg': 'SHA-256', 'content': 'cd' * 32}]
        yield 'unverifiable provenance claim', 'wrong_model_hash', m, (S, a, C), 'MODEL_HASH_MISMATCH', m
        for field in aibom.REQ['required']:
            if field in ('name', 'hashes'): continue          # identity fields: a model without them cannot be matched
            a = copy.deepcopy(A); c = comp(a, m); parts = field.split('.'); d = c
            for p in parts[:-1]: d = d[p]
            del d[parts[-1]]
            yield 'missing AI model metadata', 'drop_field', f'{m}:{field}', (S, a, C), 'MISSING_MODEL_METADATA', m
    a = copy.deepcopy(A); comp(a, 'onnxruntime')['version'] = '1.17.0'
    yield 'inconsistent AI model/runtime dependency', 'wrong_runtime_version', 'onnxruntime', (S, a, C), 'INCONSISTENT_RUNTIME', 'onnxruntime'
    for k in GT['certificates']:
        c = copy.deepcopy(C); c['components'] = [x for x in c['components'] if x.get('bom-ref') != f'cert:{k}']
        yield 'undeclared cryptographic asset', 'drop_certificate', k, (S, A, c), 'CERT_UNDECLARED', GT['certificates'][k]['path']
        c = copy.deepcopy(C); x = next(x for x in c['components'] if x.get('bom-ref') == f'cert:{k}')
        x['cryptoProperties']['certificateProperties']['notValidAfter'] = '2031-01-01T00:00:00Z'
        yield 'cryptographic claim contradicted', 'wrong_validity', k, (S, A, c), 'CERT_CLAIM_MISMATCH', f'{k} certificate'


def part_a():
    S, A, C = (json.loads((EX / 'correct' / f).read_text()) for f in ('sbom.json', 'aibom.json', 'cbom.json'))
    rec, ev, root = evidence_of(B / 'firmware.bin')
    base = verify(ev, root, S, A, C); base_keys = {key(f) for f in base}
    base_decl = [f for f in base if f['code'] in DECL and f['status'] == 'CONFIRMED']
    rows, per = [], collections.defaultdict(lambda: {'applied': 0, 'detected': 0, 'side_effects': 0})
    for cls, op, tgt, (s, a, c), code, subj in mutations(S, A, C):
        got = verify(ev, root, s, a, c); new = [f for f in got if key(f) not in base_keys]
        hit = any(f['code'] == code and subj in str(f['subject']) for f in new)
        side = [f for f in new if not (f['code'] == code and subj in str(f['subject'])) and f['status'] == 'CONFIRMED']
        rows.append({'class': cls, 'operator': op, 'target': tgt, 'expected': code, 'detected': hit,
                     'side_effects': [(f['code'], f['subject']) for f in side]})
        p = per[cls]; p['applied'] += 1; p['detected'] += hit; p['side_effects'] += len(side)
    # device-level ground truth (independent of declarations)
    exp_dev = {('VULNERABLE_COMPONENT', 'mosquitto'): 2, ('CERT_EXPIRED', 'etc/ota/ota_signing.crt'): 1, ('CERT_SELF_SIGNED', 'etc/ota/ota_signing.crt'): 1,
               ('WEAK_KEY', 'etc/ota/ota_signing.crt'): 1, ('DEPRECATED_PRIMITIVE', 'etc/ota/ota_signing.crt'): 1, ('PRIVATE_KEY_IN_IMAGE', 'etc/mosquitto/certs/server.key'): 1}
    dev = collections.Counter((f['code'], f['subject']) for f in base if f['status'] == 'CONFIRMED' and f['code'] not in DECL)
    neg = {'CA certificate flagged self-signed': any(f['code'] == 'CERT_SELF_SIGNED' and 'ca.crt' in f['subject'] for f in base),
           'valid server certificate flagged': any(f['code'].startswith('CERT_') and 'server.crt' in f['subject'] for f in base),
           'OpenSSL CVEs reported vulnerable despite backports': any(f['code'] == 'VULNERABLE_COMPONENT' and f['subject'] == 'libssl3t64' for f in base)}
    return {'mutations': rows, 'per_class': dict(per), 'correct_bom_declaration_false_positives': [(f['code'], f['subject']) for f in base_decl],
            'device_level': {'expected': {f'{k[0]}|{k[1]}': v for k, v in exp_dev.items()}, 'found': {f'{k[0]}|{k[1]}': v for k, v in dev.items()},
                             'all_expected_found': all(dev.get(k, 0) >= v for k, v in exp_dev.items()),
                             'unexpected': [f'{k[0]}|{k[1]}' for k in dev if k not in exp_dev]},
            'negative_controls_violated': {k: v for k, v in neg.items()},
            'abstentions_on_correct_boms': collections.Counter(f['code'] for f in base if f['status'] == 'UNVERIFIED')}


def variant(name, fn):
    """Copy the rootfs, apply fn(rootfs), repack as vendor firmware (header + SquashFS)."""
    w = pathlib.Path(tempfile.mkdtemp(prefix=f'bomvar-{name}-')); r = w / 'rootfs'
    shutil.copytree(B / 'rootfs', r, symlinks=True); fn(r)
    sq = w / 'r.sqfs'; sp.run(['mksquashfs', str(r), str(sq), '-noappend', '-comp', 'gzip', '-all-root', '-quiet'], check=True, capture_output=True)
    fw = w / 'firmware.bin'; fw.write_bytes((B / 'firmware.bin').read_bytes()[:64] + sq.read_bytes()); return fw


def strip_all(r):
    for p in r.rglob('*'):
        if p.is_file() and not p.is_symlink() and p.read_bytes()[:4] == b'\x7fELF': sp.run(['strip', '--strip-all', str(p)], capture_output=True)


def no_docs(r):
    shutil.rmtree(r / 'var/lib/dpkg', ignore_errors=True); shutil.rmtree(r / 'usr/share/doc', ignore_errors=True); shutil.rmtree(r / 'usr/share/licenses', ignore_errors=True)


def proprietary(r):
    src = pathlib.Path(tempfile.mkdtemp()) / 'a.c'; src.write_text('int main(void){return 0;}\n')
    sp.run(['gcc', '-O2', '-s', str(src), '-o', str(r / 'usr/sbin/vendor_agent')], check=True)


def encrypted():
    w = pathlib.Path(tempfile.mkdtemp(prefix='bomvar-enc-')); fw = w / 'firmware.enc'
    data = (B / 'firmware.bin').read_bytes(); key = os.urandom(32); iv = os.urandom(16)
    r = sp.run(['openssl', 'enc', '-aes-256-ctr', '-K', key.hex(), '-iv', iv.hex()], input=data, capture_output=True, check=True)
    fw.write_bytes(b'EGW1ENC\0' + r.stdout); return fw


def part_b():
    S, A, C = (json.loads((EX / 'correct' / f).read_text()) for f in ('sbom.json', 'aibom.json', 'cbom.json'))
    base_rec, base_ev, base_root = evidence_of(B / 'firmware.bin'); base = {key(f) for f in verify(base_ev, base_root, S, A, C)}
    out = {}
    for name, img in (('tarball', B / 'firmware.tar.gz'), ('stripped_binaries', variant('strip', strip_all)), ('no_package_db_or_docs', variant('nodocs', no_docs)),
                      ('proprietary_binary', variant('prop', proprietary)), ('encrypted_image', encrypted())):
        t = time.time(); rec, ev, root = evidence_of(img); f = verify(ev, root, S, A, C)
        ks = {key(x) for x in f}
        out[name] = {'extraction': rec['status'], 'steps': rec['steps'], 'warnings': rec['warnings'], 'seconds': round(time.time() - t, 2),
                     'components_with_version': sorted(k for k, c in (ev or {}).get('components', {}).items() if c.get('version')),
                     'new_confirmed': sorted({(x['code'], x['subject']) for x in f if key(x) not in base and x['status'] == 'CONFIRMED'}),
                     'new_unverified': sorted({(x['code'], x['subject']) for x in f if key(x) not in base and x['status'] == 'UNVERIFIED'}),
                     'lost': sorted({(k[0], k[1]) for k in base - ks})}
    return out


def part_c():
    res = {}
    if SYFT.exists():
        t = time.time()
        r = sp.run([str(SYFT), f'dir:{B / "rootfs"}', '-o', 'cyclonedx-json', '-q'], capture_output=True, text=True, env={**os.environ, 'SYFT_CHECK_FOR_APP_UPDATE': 'false'})
        doc = json.loads(r.stdout) if r.returncode == 0 else {'components': []}
        sc = {c.get('name'): c.get('version') for c in doc.get('components', []) if c.get('type') in ('library', 'application', 'framework', 'operating-system')}
        ver = subprocess_out([str(SYFT), 'version'])
        gt = GT['components']; _, ev, _ = evidence_of(B / 'firmware.bin')
        ours = {k: c.get('version') for k, c in ev['components'].items()}
        res['syft'] = {'version': next((l.split()[-1] for l in ver.splitlines() if l.startswith('Version')), None), 'seconds': round(time.time() - t, 1),
                       'components': sc,
                       'ground_truth': {n: {'truth': g['version'], 'syft': sc.get(n), 'bomcheck': ours.get(n)} for n, g in gt.items()},
                       'models_reported': [c.get('name') for c in doc.get('components', []) if c.get('type') == 'machine-learning-model'],
                       'certificates_reported': [c.get('name') for c in doc.get('components', []) if (c.get('cryptoProperties') or {}).get('assetType') == 'certificate']}
    else:
        res['syft'] = 'not available (set SYFT=/path/to/syft)'
    _, ev, _ = evidence_of(B / 'firmware.bin'); naive, ours = [], []
    for n, c in ev['components'].items():
        for status, a in vuln.match(n, c.get('version'), c.get('source'), None):    # naive: ignore backport evidence
            naive.append((n, a['id']))
        for status, a in vuln.match(n, c.get('version'), c.get('source'), c.get('changelog_cves')):
            ours.append((n, a['id'], status))
    res['vulnerability_matching'] = {'naive_version_only': naive, 'with_backport_evidence': ours,
                                     'note': 'grype/trivy databases were not reachable from the build environment; advisory snapshot in bomcheck/rules/advisories.json'}
    return res


def subprocess_out(a):
    try: return sp.run(a, capture_output=True, text=True).stdout
    except OSError: return ''


def main():
    if not (B / 'firmware.bin').exists(): sys.exit('run examples/edge-gateway/build_image.py and make_boms.py first')
    OUT.mkdir(parents=True, exist_ok=True); t = time.time()
    res = {'A_seeded_defects': part_a(), 'B_variants': part_b(), 'C_baselines': part_c()}
    res['seconds'] = round(time.time() - t, 1)
    (OUT / 'summary.json').write_text(json.dumps(res, indent=1, default=list))
    pa = res['A_seeded_defects']
    tot = sum(v['applied'] for v in pa['per_class'].values()); det = sum(v['detected'] for v in pa['per_class'].values())
    side = sum(v['side_effects'] for v in pa['per_class'].values())
    print(f"A: {det}/{tot} seeded defects detected, {side} side effects, correct-BOM declaration FPs: {len(pa['correct_bom_declaration_false_positives'])}, "
          f"device-level all found: {pa['device_level']['all_expected_found']}")
    for k, v in res['B_variants'].items(): print(f"B: {k:22} {v['extraction']:12} +conf {len(v['new_confirmed'])} +unver {len(v['new_unverified'])} lost {len(v['lost'])}")
    print('C:', json.dumps(res['C_baselines'].get('syft', {}).get('ground_truth') if isinstance(res['C_baselines'].get('syft'), dict) else res['C_baselines']['syft']))
    print(f"-> {OUT / 'summary.json'} ({res['seconds']} s)")


if __name__ == '__main__':
    main()
