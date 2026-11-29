#!/usr/bin/env python3
"""Continuous assurance across software and policy changes (separate DEVELOPMENT experiment).

Uses the unchanged verifier (run_e2e.run_scenario, engine.reconcile); only the Mosquitto build
under test is switched by pointing run_e2e at another source tree. A password file can be
carried over from an older deployment through a stand-in for mosquitto_passwd that copies it.

Deployments (identical listener: tls_version tlsv1.2 + two ECDHE-RSA-GCM suites, password auth):
  V1 2.0.20, password file created by 2.0.20                 -> predicted 101 iterations
  V2 2.0.23, password file created by 2.0.23                 -> predicted 101 (source default unchanged)
  V3 2.1.4,  password file created by 2.1.4                  -> predicted 20,000 (new default)
  V4 2.1.4,  password file carried over from V1 (upgrade)    -> predicted 101 (records not rehashed)
  V5 2.1.4,  fresh passwords, OpenSSL system policy MinProtocol=TLSv1.3 (policy change)
  V6 2.1.4,  carried-over passwords + the same policy change
The 'manufacturer CBOM' is V1's evidence-derived CBOM (written for the 2.0.20 deployment). It is
re-verified, unchanged, against every later deployment to show which declarations need updating.
"""
import json, os, pathlib, shutil, stat, subprocess as sp, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / 'experiments', ROOT / 'monitor'): sys.path.insert(0, str(p))
import run_e2e  # noqa: E402
from cryptoclaim import cbom, config_baseline, engine  # noqa: E402

TREES = {'2.0.20': os.environ.get('MOSQ_2020', '/home/claude/src-mosquitto'),
         '2.0.23': os.environ.get('MOSQ_2023', '/home/claude/mosq-2.0.23'),
         '2.1.4': os.environ.get('MOSQ_214', '/home/claude/mosq-2.1.4')}
LISTENER = {'tls_version': 'tlsv1.2', 'ciphers': 'ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384'}
POLICY = 'MinProtocol = TLSv1.3\n'
PLAN = [  # name, version, password source, policy, predicted observed iterations
    ('V1_2.0.20_fresh', '2.0.20', 'fresh', None, 101),
    ('V2_2.0.23_fresh', '2.0.23', 'fresh', None, 101),
    ('V3_2.1.4_fresh', '2.1.4', 'fresh', None, 20000),
    ('V4_2.1.4_carried', '2.1.4', 'carry', None, 101),
    ('V5_2.1.4_fresh_policy', '2.1.4', 'fresh', POLICY, 20000),
    ('V6_2.1.4_carried_policy', '2.1.4', 'carry', POLICY, 101),
]


def use_tree(path, carry=None, work=None):
    m = pathlib.Path(path)
    run_e2e.MOSQ, run_e2e.BROKER, run_e2e.PUB = m, m / 'src/mosquitto', m / 'client/mosquitto_pub'
    run_e2e.PASSWD = m / 'apps/mosquitto_passwd/mosquitto_passwd'
    if carry:   # stand-in password tool: copy the carried-over file to the requested path
        s = work / 'carry_passwd.sh'
        s.write_text(f'#!/bin/sh\n# args: -H <type> -c -b <file> <user> <password>\ncp "{carry}" "$5"\n')
        s.chmod(s.stat().st_mode | stat.S_IEXEC); run_e2e.PASSWD = s


def evidence(r, out, name):
    dep = {x['asset']: x['outcome'] for x in r['deployment_records']}
    for a in r['password_file_assets']: dep[a] = 'enabled'
    pw_attrs = config_baseline.password_assets(str(out / name / 'passwd'))[1]
    tls_mods = tuple(sorted({pathlib.Path(l['path']).name for l in r['inventory']['libraries'] if 'libssl' in l['path']}))
    return r['inventory'], dep, engine.behaviour_assets(r['behaviour_summary'], 'mosquitto', tls_mods), pw_attrs


def main():
    out = ROOT / 'results/version_change'; out.mkdir(parents=True, exist_ok=True); run_e2e.OUT = out
    (out / 'design.json').write_text(json.dumps({'plan': PLAN, 'listener': LISTENER, 'trees': TREES}, indent=1))
    work = pathlib.Path(tempfile.mkdtemp(prefix='cc-version-'))
    sp.run(['gcc', '-O2', '-shared', '-fPIC', str(ROOT / 'monitor/cv_monitor.c'), '-o', str(work / 'cv_monitor.so'), '-ldl', '-lcrypto', '-lpthread'], check=True)
    certs = work / 'certs'; certs.mkdir(); run_e2e.make_certs(certs)
    results, carried, base = {}, None, None
    for name, ver, pw, policy, predicted in PLAN:
        use_tree(TREES[ver], carry=carried if pw == 'carry' else None, work=work)
        spec = {'conf': dict(LISTENER), 'password': 'sha512-pbkdf2', **({'openssl_conf': policy} if policy else {})}
        r = run_e2e.run_scenario(name, spec, work, certs)
        if name.startswith('V1'):
            carried = work / 'v1_passwd'; shutil.copy(out / name / 'passwd', carried)
            base = json.loads((out / name / 'cbom_evidence.json').read_text())
            (out / 'manufacturer_cbom_from_V1.json').write_text(json.dumps(base, indent=1))
        inv, dep, beh, pw_attrs = evidence(r, out, name)
        p = cbom.parse(base)
        rep = engine.reconcile(p['assets'], inv, dep, beh, p['scope'], p['attrs'], pw_attrs, p['ambiguous'], p['unsupported'])
        kdf = r['behaviour_summary']['kdf']
        observed = sorted({k['iter'] for k in kdf})
        disc = [(x['asset'], x['verdict']) for x in rep['assets'] if x['verdict'] in engine.DISCREPANCY]
        attrs = {f"{x['asset']}|{k}": v for x in rep['assets'] for k, v in x['attributes'].items()}
        results[name] = {'mosquitto': ver, 'binary_sha256': r['inventory']['binary_sha256'], 'password_file': pw, 'policy': policy,
                         'predicted_iterations': predicted, 'observed_iterations': observed, 'file_iterations': pw_attrs,
                         'prediction_holds': observed == [predicted], 'logins_ok': [w['rc'] for w in r['workload']],
                         'monitor_status': r['behaviour_summary']['status'],
                         'vs_manufacturer_cbom': {'counts': rep['counts'], 'discrepancies': disc, 'attributes': attrs},
                         'policy_findings': [f for f in engine.policy(rep['assets'], r['behaviour_summary']['status'])['findings'] if f['asset'].startswith(('kdf', 'proto'))]}
        print(f"{name}: iterations observed {observed} (predicted {predicted}) {'OK' if observed == [predicted] else 'DIFFERS'} | "
              f"vs V1 CBOM: discrepancies {disc} | attributes {{{', '.join(f'{k}: {v['status']}' for k, v in attrs.items())}}}")
    (out / 'summary.json').write_text(json.dumps(results, indent=1, default=str))


if __name__ == '__main__':
    main()
