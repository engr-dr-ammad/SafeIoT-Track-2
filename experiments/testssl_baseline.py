#!/usr/bin/env python3
"""External baseline: testssl.sh vs CryptoClaim's deployment evidence on identical broker configurations.

For each development scenario S1-S9 the broker is started with the same listener configuration
and OpenSSL system policy as in run_e2e.py (no monitor, no password file: testssl.sh only
observes TLS). testssl.sh runs with -p -E -f -S (protocols, every cipher, forward secrecy incl.
groups and signature algorithms, server defaults incl. certificate and session tickets).
Only overlapping capabilities are compared: protocol versions, cipher suites, key-exchange
groups, signature schemes, certificate key and signature algorithm. Assets outside one tool's
candidate list are reported as such, not as errors of the other tool.
Requires: testssl.sh checkout (TESTSSL, default ../ext/testssl.sh), hexdump, a DNS lookup tool.
"""
import json, os, pathlib, signal, subprocess as sp, sys, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / 'experiments', ROOT / 'monitor'): sys.path.insert(0, str(p))
import run_e2e  # noqa: E402
from cryptoclaim import probe  # noqa: E402

TESTSSL_PIN = 'e921d68e5e748cba438dd600b7e9923a1e1bd316'   # exact commit behind Table 8
TESTSSL = pathlib.Path(os.environ.get('TESTSSL', str(ROOT.parent / 'ext/testssl.sh/testssl.sh')))
GROUP = {'prime256v1': 'secp256r1', 'secp384r1': 'secp384r1', 'secp521r1': 'secp521r1', 'X25519': 'x25519', 'X448': 'x448'}
SIG = {'RSA-PSS-RSAE': 'rsa_pss_rsae', 'RSA-PSS-PSS': 'rsa_pss_pss', 'RSA': 'rsa_pkcs1'}


def sig_name(tok):
    alg, _, h = tok.partition('+'); h = h.lower()
    if alg in SIG: return f'sigalg:{SIG[alg]}_{h}'
    if alg == 'ECDSA': return 'sigalg:' + {'sha256': 'ecdsa_secp256r1_sha256', 'sha384': 'ecdsa_secp384r1_sha384', 'sha512': 'ecdsa_secp521r1_sha512', 'sha1': 'ecdsa_sha1'}.get(h, f'ecdsa_{h}')
    if alg.lower() == 'ed25519': return 'sigalg:ed25519'
    return f'sigalg:{tok}'


def parse(records):
    out, extra = set(), {}
    for x in records:
        i, f = x['id'], x['finding']
        if i in ('TLS1', 'TLS1_1', 'TLS1_2', 'TLS1_3') and f.startswith('offered'):
            out.add({'TLS1': 'proto:tls1', 'TLS1_1': 'proto:tls1.1', 'TLS1_2': 'proto:tls1.2', 'TLS1_3': 'proto:tls1.3'}[i])
        elif i.startswith('cipher-') and f.split():
            out.add('suite:' + f.split()[-1])
        elif i == 'FS_ECDHE_curves':
            out |= {'group:' + GROUP.get(g, g) for g in f.split()}
        elif i == 'DH_groups':
            out |= {'group:' + g for g in f.split() if g.startswith('ffdhe')}
        elif i in ('FS_TLS12_sig_algs', 'FS_TLS13_sig_algs'):
            out |= {sig_name(t) for t in f.split()}
        elif i == 'cert_keySize':
            w = f.split(); out.add(f'certkey:{w[0]}-{w[1]}')
        elif i == 'cert_signatureAlgorithm' and f.startswith('SHA256 with RSA'):
            out.add('certsig:sha256WithRSAEncryption')
        elif i == 'TLS_session_ticket':
            extra['session_ticket'] = f
        elif i in ('scanProblem',):
            extra.setdefault('problems', []).append(f)
    return out, extra


def main():
    out = ROOT / 'results/baseline_testssl'; out.mkdir(parents=True, exist_ok=True)
    ver = sp.run(['bash', str(TESTSSL), '--version'], capture_output=True, text=True).stdout
    commit = sp.run(['git', '-C', str(TESTSSL.parent), 'log', '-1', '--format=%H %cs'], capture_output=True, text=True).stdout.strip()
    if not commit.startswith(TESTSSL_PIN) and os.environ.get('TESTSSL_ALLOW_UNPINNED') != '1':
        raise SystemExit(f'testssl.sh is at {commit or "unknown"}, not the pinned {TESTSSL_PIN} (scripts/fetch_testssl.sh); '
                         'set TESTSSL_ALLOW_UNPINNED=1 to run anyway (results are then not comparable to Table 8)')
    w = pathlib.Path(tempfile.mkdtemp(prefix='cc-testssl-')); c = w / 'certs'; c.mkdir(); run_e2e.make_certs(c)
    universe = {'suite:' + i for _, i in probe.tls12_universe()} | {'suite:' + s for s in probe.TLS13} | \
        {'group:' + g for g in probe.GROUPS} | {'sigalg:' + s for s in probe.SIGALGS} | {'proto:tls1', 'proto:tls1.1', 'proto:tls1.2', 'proto:tls1.3'}
    rows = []
    for name, spec in run_e2e.SCENARIOS.items():
        port = run_e2e.free_port()
        conf = [f'listener {port} 127.0.0.1', 'user root', 'allow_anonymous true', f'cafile {c/"ca.crt"}', f'certfile {c/"server.crt"}', f'keyfile {c/"server.key"}']
        conf += [f'{k} {v}' for k, v in spec['conf'].items()]
        (w / f'{name}.conf').write_text('\n'.join(conf) + '\n')
        env = dict(os.environ, LD_LIBRARY_PATH=str(run_e2e.MOSQ / 'lib'))
        if spec.get('openssl_conf'):
            oc = w / f'{name}.cnf'
            oc.write_text('openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n[ssl_sect]\nsystem_default = sys_sect\n[sys_sect]\n' + spec['openssl_conf'])
            env['OPENSSL_CONF'] = str(oc)
        b = sp.Popen([str(run_e2e.BROKER), '-c', str(w / f'{name}.conf')], env=env, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        try:
            assert run_e2e.wait_port(port)
            j = out / f'{name}.json'; j.unlink(missing_ok=True); t = time.time()
            sp.run(['bash', str(TESTSSL), '--quiet', '--warnings', 'off', '--color', '0', '-p', '-E', '-f', '-S', '--jsonfile', str(j), f'127.0.0.1:{port}'],
                   capture_output=True, text=True, timeout=900, env={k: v for k, v in os.environ.items() if k != 'OPENSSL_CONF'})
            secs = round(time.time() - t, 1)
        finally:
            b.send_signal(signal.SIGTERM); b.wait(timeout=10)
        ts, extra = parse(json.loads(j.read_text()))
        cc_res = json.loads((ROOT / f'results/e2e/{name}/result.json').read_text())
        cc = {r['asset'] for r in cc_res['deployment_records'] if r['outcome'] == 'enabled'}
        comp = {}
        for k in ('proto', 'suite', 'group', 'sigalg', 'certkey', 'certsig'):
            a = {x for x in ts if x.startswith(k + ':')}; bb = {x for x in cc if x.startswith(k + ':')}
            ts_only = a - bb
            comp[k] = {'both': len(a & bb), 'testssl_only': sorted(ts_only), 'cryptoclaim_only': sorted(bb - a),
                       'testssl_only_outside_cryptoclaim_candidates': sorted(x for x in ts_only if k in ('proto', 'suite', 'group', 'sigalg') and x not in universe)}
        rows.append({'scenario': name, 'testssl_seconds': secs, 'comparison': comp, 'testssl_extra': extra,
                     'cryptoclaim_runtime_only': sorted(a for a in cc_res['behaviour_assets'] if a.startswith(('alg:', 'kdf:'))),
                     'cryptoclaim_status_counts': cc_res['cboms']['doc_aware']['report']['counts']})
        print(name, secs, 's', {k: (v['both'], len(v['testssl_only']), len(v['cryptoclaim_only'])) for k, v in comp.items()}, 'ticket:', extra.get('session_ticket', '-')[:40])
    (out / 'summary.json').write_text(json.dumps({'testssl_version': ver.strip()[:400], 'testssl_commit': commit, 'rows': rows}, indent=1))


if __name__ == '__main__':
    main()
