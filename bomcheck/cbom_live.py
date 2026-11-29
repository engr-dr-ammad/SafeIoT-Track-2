"""Live CBOM verification through the frozen CryptoClaim verifier (no CryptoClaim file is modified).

Runs the device's Mosquitto configuration with the same pipeline as experiments/run_e2e.py
(inventory of the loaded libraries, controlled TLS probes, EVP monitor), reconciles the declared
CBOM, and maps CryptoClaim verdicts and policy findings onto the unified taxonomy.
"""
import json, pathlib, subprocess as sp, sys, tempfile
ROOT = pathlib.Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / 'experiments', ROOT / 'monitor'): sys.path.insert(0, str(p))
from .findings import F


def run(scenario, cbom_doc, out_dir):
    import run_e2e
    from cryptoclaim import cbom, config_baseline, engine
    out = pathlib.Path(out_dir); out.mkdir(parents=True, exist_ok=True); run_e2e.OUT = out
    work = pathlib.Path(tempfile.mkdtemp(prefix='bomcheck-live-'))
    sp.run(['gcc', '-O2', '-shared', '-fPIC', str(ROOT / 'monitor/cv_monitor.c'), '-o', str(work / 'cv_monitor.so'), '-ldl', '-lcrypto', '-lpthread'],
           check=True, capture_output=True)
    certs = work / 'certs'; certs.mkdir(); run_e2e.make_certs(certs)
    spec = {'conf': scenario['mosquitto_conf'], **({'openssl_conf': scenario['openssl_conf']} if scenario.get('openssl_conf') else {}),
            **({'password': scenario['password']} if scenario.get('password') else {})}
    r = run_e2e.run_scenario('live', spec, work, certs)
    schema = cbom.validate(cbom_doc)
    if schema is not None:
        return [F('CBOM_UNVERIFIED', 'CBOM document', 'UNVERIFIED', 'high', None, None, [], 'CBOM fails CycloneDX 1.6 schema validation: ' + schema[:200])], {}
    p = cbom.parse(cbom_doc); inv = r['inventory']
    dep = {x['asset']: x['outcome'] for x in r['deployment_records']}
    for x in r['password_file_assets']: dep[x] = 'enabled'
    pw_attrs = config_baseline.password_assets(str(out / 'live' / 'passwd') if scenario.get('password') else None)[1]
    tls = tuple(sorted({pathlib.Path(l['path']).name for l in inv['libraries'] if 'libssl' in l['path']}))
    beh = engine.behaviour_assets(r['behaviour_summary'], 'mosquitto', tls)
    rep = engine.reconcile(p['assets'], inv, dep, beh, p['scope'], p['attrs'], pw_attrs, p['ambiguous'], p['unsupported'])
    pol = engine.policy(rep['assets'], r['behaviour_summary']['status'])
    return to_findings(rep, pol, r['behaviour_summary']['status']), {'report': rep, 'policy': pol, 'monitor_status': r['behaviour_summary']['status'],
                                                                     'probes': len(r['deployment_records'])}


def to_findings(rep, pol, monitor_status):
    out = []
    for a in rep['assets']:
        if a['asset'].startswith('unsupported:') and "'certificate'" in a['asset']: continue   # verified by bomcheck.certs
        v, ev = a['verdict'], [f"E={a.get('E')}", f"X={a.get('X')}", f"P_lib={a.get('P_lib')}"] + a.get('reasons', [])[:2]
        if v == 'UNDECLARED': out.append(F('CBOM_UNDECLARED', a['asset'], 'CONFIRMED', 'medium', None, 'enabled/executed', ev))
        elif v == 'UNATTRIBUTED': out.append(F('CBOM_UNDECLARED', a['asset'], 'UNVERIFIED', 'low', None, 'used, purpose unknown', ev, 'needs manual review'))
        elif v == 'CONTRADICTED': out.append(F('CBOM_CONTRADICTED', a['asset'], 'CONFIRMED', 'high', 'declared', 'rejected/absent', ev))
        elif v == 'CONFLICTING': out.append(F('CBOM_CONFLICTING', a['asset'], 'CONFIRMED', 'medium', 'declared', 'conflicting evidence', ev))
        elif v == 'UNVERIFIED': out.append(F('CBOM_UNVERIFIED', a['asset'], 'UNVERIFIED', 'info', 'declared', None, ev))
        for k, s in (a.get('attributes') or {}).items():
            if s.get('status') == 'mismatch':
                out.append(F('CBOM_ATTRIBUTE_MISMATCH', f"{a['asset']}|{k}", 'CONFIRMED', 'medium', s.get('declared'), s.get('observed'), ev[:2]))
    for p_ in pol['findings']:
        sev, asset, src, msg = p_['severity'], p_['asset'], p_['source'], p_['rule']
        if sev == 'info': continue
        code = ('WEAK_KEY' if 'bits' in msg else 'WEAK_PARAMETER' if 'iterations' in msg or 'work factor' in msg
                else 'UNSAFE_CRYPTO_USE' if 'repetition' in msg else 'DEPRECATED_PRIMITIVE')
        out.append(F(code, asset, 'CONFIRMED', 'high' if sev == 'weak' else 'medium', None, msg, [src], f'policy {src}'))
    return out
