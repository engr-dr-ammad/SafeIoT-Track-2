#!/usr/bin/env python3
"""CryptoClaim v0.5 end-to-end evaluation on Eclipse Mosquitto (loopback only).

For each broker configuration (scenario):
  1. start Mosquitto under the runtime monitor (LD_PRELOAD, shared token secret)
  2. deployment evidence: active TLS probing + served certificate + password file
  3. behaviour evidence: MQTT/TLS workload (incl. authentication), monitor log
  4. second-client cross-check of protocol/TLS1.2-suite outcomes (Python ssl)
  5. reconcile two configuration-derived CBOMs (literal, doc_aware) against evidence
  6. mutation correctness test on the evidence-derived CBOM
Scenario definitions and mutation expectations are frozen (hashed) before any run.
"""
import hashlib, json, os, pathlib, shutil, warnings, signal, socket, ssl, subprocess as sp, sys, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / 'monitor'))
from cryptoclaim import cbom, config_baseline, engine, inventory, probe  # noqa: E402
from analyse_log import analyse  # noqa: E402

MOSQ = pathlib.Path(os.environ.get('MOSQUITTO_SRC', str(pathlib.Path(__file__).resolve().parents[1] / '.work/mosquitto')))
BROKER, PUB, PASSWD = MOSQ / 'src/mosquitto', MOSQ / 'client/mosquitto_pub', MOSQ / 'apps/mosquitto_passwd/mosquitto_passwd'
OUT = ROOT / 'results/e2e'

SCENARIOS = {
    'S1_min12_gcm': {'conf': {'tls_version': 'tlsv1.2', 'ciphers': 'ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384'}},
    'S2_defaults': {'conf': {}},
    'S3_strict13': {'conf': {'tls_version': 'tlsv1.3', 'ciphers_tls1.3': 'TLS_AES_128_GCM_SHA256'}},
    'S4_legacy11': {'conf': {'tls_version': 'tlsv1.1', 'ciphers': 'ECDHE-RSA-AES128-SHA:AES128-SHA:ECDHE-RSA-AES128-GCM-SHA256'}},
    'S5_legacy_suites': {'conf': {'tls_version': 'tlsv1.2', 'ciphers': 'ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:DES-CBC3-SHA'}},
    'S6_system_policy': {'conf': {}, 'openssl_conf': 'MinProtocol = TLSv1.3\nGroups = x25519:secp256r1\n'},
    'S7_pw_legacy_sha512': {'conf': {'tls_version': 'tlsv1.3', 'ciphers_tls1.3': 'TLS_AES_128_GCM_SHA256'}, 'password': 'sha512'},
    'S8_pw_default_pbkdf2': {'conf': {'tls_version': 'tlsv1.3', 'ciphers_tls1.3': 'TLS_AES_128_GCM_SHA256'}, 'password': 'sha512-pbkdf2'},
    # attribution control for S1: identical config, session tickets disabled by OpenSSL system policy
    'S9_min12_gcm_no_tickets': {'conf': {'tls_version': 'tlsv1.2', 'ciphers': 'ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384'}, 'openssl_conf': 'Options = -SessionTicket\n'},
}
# Mutation operators applied to the evidence-derived CBOM; expected verdict fixed a priori.
MUTATIONS = {
    'drop_enabled_suite': 'UNDECLARED', 'add_rejected_suite': 'CONTRADICTED', 'add_suite_absent_from_artifact': 'CONTRADICTED',
    'drop_enabled_protocol': 'UNDECLARED', 'add_rejected_protocol': 'CONTRADICTED', 'drop_enabled_group': 'UNDECLARED',
    'add_rejected_group': 'CONTRADICTED', 'wrong_certificate_key': 'CONTRADICTED', 'wrong_kdf_iterations': 'mismatch',
    'drop_observed_algorithm': 'UNDECLARED', 'add_unobserved_algorithm': 'UNVERIFIED',
}


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0)); return s.getsockname()[1]


def wait_port(port, t=5):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(('127.0.0.1', port), 0.2).close(); return True
        except OSError:
            time.sleep(0.05)
    return False


def make_certs(d):
    sp.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', d / 'ca.key', '-out', d / 'ca.crt', '-days', '30', '-subj', '/CN=CryptoClaim Test CA'], check=True, capture_output=True)
    sp.run(['openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', d / 'server.key', '-out', d / 'server.csr', '-subj', '/CN=localhost'], check=True, capture_output=True)
    (d / 'ext.cnf').write_text('subjectAltName=DNS:localhost,IP:127.0.0.1\n')
    sp.run(['openssl', 'x509', '-req', '-in', d / 'server.csr', '-CA', d / 'ca.crt', '-CAkey', d / 'ca.key', '-CAcreateserial', '-out', d / 'server.crt', '-days', '30', '-extfile', d / 'ext.cnf'], check=True, capture_output=True)


def python_ssl_check(port, cafile, records):
    """Second client implementation (CPython ssl module; same OpenSSL library, different client code)."""
    agree = disagree = 0; detail = []
    vmap = {'proto:tls1': ssl.TLSVersion.TLSv1, 'proto:tls1.1': ssl.TLSVersion.TLSv1_1, 'proto:tls1.2': ssl.TLSVersion.TLSv1_2, 'proto:tls1.3': ssl.TLSVersion.TLSv1_3}
    osname = {iana: osn for osn, iana in probe.tls12_universe()}
    for r in records:
        a, o = r['asset'], r['outcome']
        if o not in ('enabled', 'rejected'):
            continue
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.load_verify_locations(cafile); ctx.check_hostname = False
        if a in vmap:
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', DeprecationWarning); ctx.minimum_version = ctx.maximum_version = vmap[a]
            if a != 'proto:tls1.3': ctx.set_ciphers('ALL:@SECLEVEL=0')
        elif a.startswith('suite:') and a[6:] in osname:
            ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            try: ctx.set_ciphers(osname[a[6:]] + ':@SECLEVEL=0')
            except ssl.SSLError: continue
        else:
            continue
        try:
            with socket.create_connection(('127.0.0.1', port), 3) as s, ctx.wrap_socket(s, server_hostname='localhost') as t:
                got = 'enabled'
        except (ssl.SSLError, ConnectionError, OSError):
            got = 'rejected'
        if got == o: agree += 1
        else: disagree += 1; detail.append({'asset': a, 'openssl_s_client': o, 'python_ssl': got})
    return {'agree': agree, 'disagree': disagree, 'disagreements': detail}


def evidence_truth_cbom(dep_state, behaviour, deploy_attrs):
    live = {a for a, s in dep_state.items() if s == 'enabled'} | set(behaviour)
    attrs = {a: {**deploy_attrs.get(a, {}), **behaviour.get(a, {})} for a in live if a.startswith('kdf:')}
    return live, attrs


def mutate(truth, attrs, dep_state, inv, behaviour):
    """Yield (operator, mutated_assets, mutated_attrs, target_asset)."""
    en = lambda k: sorted(a for a in truth if a.startswith(k) and dep_state.get(a) == 'enabled')
    rj = lambda k: sorted(a for a, s in dep_state.items() if a.startswith(k) and s == 'rejected')
    caps = set(inv['lib'].get('suite', []))
    ops = []
    if en('suite:'): ops.append(('drop_enabled_suite', truth - {en('suite:')[0]}, attrs, en('suite:')[0]))
    if rj('suite:'): ops.append(('add_rejected_suite', truth | {rj('suite:')[0]}, attrs, rj('suite:')[0]))
    absent = 'suite:TLS_RSA_WITH_RC4_128_SHA'
    if absent not in caps: ops.append(('add_suite_absent_from_artifact', truth | {absent}, attrs, absent))
    if en('proto:'): ops.append(('drop_enabled_protocol', truth - {en('proto:')[0]}, attrs, en('proto:')[0]))
    if rj('proto:'): ops.append(('add_rejected_protocol', truth | {rj('proto:')[0]}, attrs, rj('proto:')[0]))
    if en('group:'): ops.append(('drop_enabled_group', truth - {en('group:')[0]}, attrs, en('group:')[0]))
    if rj('group:'): ops.append(('add_rejected_group', truth | {rj('group:')[0]}, attrs, rj('group:')[0]))
    ck = [a for a in truth if a.startswith('certkey:')]
    if ck: ops.append(('wrong_certificate_key', (truth - {ck[0]}) | {'certkey:RSA-4096'}, attrs, 'certkey:RSA-4096', {ck[0]: 'UNDECLARED'}))
    kd = [a for a in truth if a.startswith('kdf:')]
    if kd: ops.append(('wrong_kdf_iterations', truth, {**attrs, kd[0]: {'iterations': '10000'}}, kd[0]))
    beh_only = sorted(a for a in behaviour if dep_state.get(a) != 'enabled' and behaviour[a]['purposes'] == {'unknown'} and not any(a in engine.implied_algs(x[6:]) for x in truth if x.startswith('suite:')))  # unknown purpose, nothing implies it
    if beh_only: ops.append(('drop_observed_algorithm', truth - {beh_only[0]}, attrs, beh_only[0]))
    ops.append(('add_unobserved_algorithm', truth | {'alg:AES-128-CCM'}, attrs, 'alg:AES-128-CCM'))
    return ops


def run_scenario(name, spec, work, certs, inv=None):
    d = OUT / name
    if d.exists(): shutil.rmtree(d)
    d.mkdir(parents=True)
    port = free_port()
    conf = [f'listener {port} 127.0.0.1', 'user root', f'cafile {certs/"ca.crt"}', f'certfile {certs/"server.crt"}', f'keyfile {certs/"server.key"}']
    conf += [f'{k} {v}' for k, v in spec['conf'].items()]
    user, pw = 'device01', 'correct-horse-7'
    if spec.get('password'):
        pf = d / 'passwd'
        sp.run([str(PASSWD), '-H', spec['password'], '-c', '-b', str(pf), user, pw], check=True, capture_output=True)
        conf += [f'password_file {pf}', 'allow_anonymous false']
    else:
        conf += ['allow_anonymous true']
    conf_text = '\n'.join(conf) + '\n'; (d / 'mosquitto.conf').write_text(conf_text)
    env = dict(os.environ, LD_LIBRARY_PATH=str(MOSQ / 'lib'), LD_PRELOAD=str(work / 'cv_monitor.so'), CV_LOG=str(d / 'monitor.log'), CV_SECRET_FILE=str(work / f'{name}.secret'), CV_RUN_ID=name)  # secret stays outside results
    if spec.get('openssl_conf'):
        oc = d / 'openssl.cnf'
        oc.write_text('openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n[ssl_sect]\nsystem_default = sys_sect\n[sys_sect]\n' + spec['openssl_conf'])
        env['OPENSSL_CONF'] = str(oc)
    log = open(d / 'broker.out', 'w')
    proc = sp.Popen([str(BROKER), '-c', str(d / 'mosquitto.conf'), '-v'], env=env, stdout=log, stderr=sp.STDOUT)
    try:
        if not wait_port(port):
            raise RuntimeError(f'{name}: broker did not start')
        ienv = {k: v for k, v in env.items() if k not in ('LD_PRELOAD', 'CV_LOG', 'CV_SECRET_FILE', 'CV_RUN_ID')}
        inv = inventory.analyse(str(BROKER), proc.pid, ienv)
        inv['universe'] = {'suite': sorted({'suite:' + i for _, i in probe.tls12_universe()} | {'suite:' + x for x in probe.TLS13} | set(inv['lib'].get('suite', []))),
                           'group': ['group:' + g for g in probe.GROUPS], 'sigalg': ['sigalg:' + x for x in probe.SIGALGS]}
        records, probe_meta = probe.probe(port, str(certs / 'ca.crt'), suite_table={x[6:] for x in inv['lib'].get('suite', [])})
        cross = python_ssl_check(port, str(certs / 'ca.crt'), records)
        # behaviour workload: 3 connections x 30 QoS1 publishes at the highest version, plus 1 at TLS1.2 if enabled
        enabled = {r['asset'] for r in records if r['outcome'] == 'enabled'}
        cenv = dict(os.environ, LD_LIBRARY_PATH=str(MOSQ / 'lib'))
        auth = ['-u', user, '-P', pw] if spec.get('password') else []
        work_runs = []
        for ver in ([None] * 3) + (['tlsv1.2'] if 'proto:tls1.2' in enabled and 'proto:tls1.3' in enabled else []):
            a = [str(PUB), '-h', 'localhost', '-p', str(port), '--cafile', str(certs / 'ca.crt'), '-t', 'plant/line1/temp', '-m', 'reading', '--repeat', '30', '--repeat-delay', '0', '-q', '1'] + auth
            if ver: a += ['--tls-version', ver]
            r = sp.run(a, env=cenv, capture_output=True, text=True, timeout=20); work_runs.append({'tls_version': ver or 'max', 'rc': r.returncode, 'err': r.stderr[-200:]})
        if spec.get('password'):  # a failed authentication attempt is also exercised
            a = [str(PUB), '-h', 'localhost', '-p', str(port), '--cafile', str(certs / 'ca.crt'), '-t', 't', '-m', 'x', '-u', user, '-P', 'wrong']
            r = sp.run(a, env=cenv, capture_output=True, text=True, timeout=10); work_runs.append({'auth': 'wrong-password', 'rc': r.returncode})
    finally:
        proc.send_signal(signal.SIGTERM); proc.wait(timeout=10); log.close()
    beh = analyse((d / 'monitor.log').read_text())
    dep_state = {r['asset']: r['outcome'] for r in records}
    pw_assets, pw_attrs = config_baseline.password_assets(str(d / 'passwd') if spec.get('password') else None)
    for a in pw_assets: dep_state[a] = 'enabled'
    tls_mods = tuple(sorted({pathlib.Path(l['path']).name for l in inv['libraries'] if 'libssl' in l['path']}))
    behaviour = engine.behaviour_assets(beh, 'mosquitto', tls_mods)   # empty if the monitor log failed integrity checks
    live = {a for a, st in dep_state.items() if st == 'enabled'} | set(behaviour)
    truth_attrs = {a: {**pw_attrs.get(a, {}), **behaviour.get(a, {}).get('attrs', {})} for a in live if a.startswith('kdf:')}
    ser = lambda b: {a: {**v, 'purposes': sorted(v['purposes']), 'callers': sorted(v['callers'])} for a, v in b.items()}
    result = {'scenario': name, 'config': conf_text, 'openssl_conf': spec.get('openssl_conf'), 'port': port, 'inventory': inv,
              'deployment_records': records, 'probe_meta': probe_meta, 'cross_check_python_ssl': cross, 'workload': work_runs, 'behaviour_summary': beh,
              'behaviour_assets': ser(behaviour), 'behaviour_excluded': beh['status'] == 'integrity_failure', 'password_file_assets': sorted(pw_assets), 'evidence_live_assets': sorted(live), 'cboms': {}}
    layers = {'I': inv, 'E': dep_state, 'B': behaviour}
    empty_inv = {'app_present': [], 'lib': {}, 'lib_complete': {}, 'universe': inv['universe']}

    def rec(parsed, use='IEB'):
        return engine.reconcile(parsed['assets'], inv if 'I' in use else empty_inv, dep_state if 'E' in use else {}, behaviour if 'B' in use else {},
                                parsed['scope'], parsed['attrs'], pw_attrs if 'E' in use else {}, parsed['ambiguous'], parsed['unsupported'])
    for mode in ('literal', 'doc_aware'):
        decl, attrs = config_baseline.derive(conf_text, mode)
        doc = cbom.build(decl, 'deployment', attrs=attrs); err = cbom.validate(doc); parsed = cbom.parse(doc)
        (d / f'cbom_{mode}.json').write_text(json.dumps(doc, indent=1))
        rep = rec(parsed)
        abl = {}
        for use in ('I', 'E', 'B', 'IE', 'IB', 'EB', 'IEB'):
            r = rec(parsed, use)
            abl[use] = {'discrepancies': sorted(f"{x['asset']}={x['verdict']}" for x in r['assets'] if x['verdict'] in engine.DISCREPANCY),
                        'attribute_mismatch': sorted(f"{x['asset']}.{k}" for x in r['assets'] for k, st in x['attributes'].items() if st['status'] in ('mismatch', 'conflicting')),
                        'unverified_claims': sum(1 for x in r['assets'] if x['declared'] and x['verdict'] == 'UNVERIFIED'),
                        'unattributed': sum(1 for x in r['assets'] if x['verdict'] == 'UNATTRIBUTED'),
                        'supported_claims': sum(1 for x in r['assets'] if x['declared'] and x['verdict'] == 'SUPPORTED')}
        result['cboms'][mode] = {'schema_valid': err is None, 'schema_error': err, 'roundtrip_equal': parsed['assets'] == decl,
                                 'parse_problems': parsed['problems'], 'declared': sorted(decl), 'report': rep, 'ablation': abl}
    tdoc = cbom.build(live, 'deployment', attrs=truth_attrs); (d / 'cbom_evidence.json').write_text(json.dumps(tdoc, indent=1))
    tparsed = cbom.parse(tdoc)
    base = rec(tparsed); base_v = {r['asset']: r['verdict'] for r in base['assets']}
    muts = []
    for op, assets, attrs, target, *allowed in mutate(live, truth_attrs, dep_state, inv, behaviour):
        allowed = allowed[0] if allowed else {}  # replacement = drop + add: the dropped value is expected to become UNDECLARED
        doc = cbom.build(assets, 'deployment', attrs=attrs); valid = cbom.validate(doc) is None
        r = rec(cbom.parse(doc)); v = {x['asset']: x for x in r['assets']}
        if op == 'wrong_kdf_iterations':
            got = v[target]['attributes'].get('iterations', {}).get('status')
            exp = MUTATIONS[op]
        else:
            got, exp = v.get(target, {}).get('verdict'), MUTATIONS[op]
        side = {a: (base_v.get(a), v.get(a, {}).get('verdict')) for a in set(v) | set(base_v) if a != target and base_v.get(a) != v.get(a, {}).get('verdict') and allowed.get(a) != v.get(a, {}).get('verdict')}
        muts.append({'operator': op, 'target': target, 'expected': exp, 'observed': got, 'schema_valid': valid, 'correct': got == exp and not side, 'side_effects': side})
    result['evidence_cbom'] = {'schema_valid': cbom.validate(tdoc) is None, 'baseline_counts': base['counts'], 'baseline_attribute_counts': base['attribute_counts']}
    result['mutations'] = muts
    result['policy'] = engine.policy(base['assets'], beh['status'])
    (d / 'result.json').write_text(json.dumps(result, indent=1, default=sorted))
    return result


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    frozen = json.dumps({'scenarios': SCENARIOS, 'mutations': MUTATIONS}, sort_keys=True)
    design_sha = hashlib.sha256(frozen.encode()).hexdigest()
    (OUT / 'design.json').write_text(frozen); (OUT / 'design.sha256').write_text(design_sha + '\n')
    work = pathlib.Path(tempfile.mkdtemp(prefix='cc04-'))
    sp.run(['gcc', '-O2', '-shared', '-fPIC', str(ROOT / 'monitor/cv_monitor.c'), '-o', str(work / 'cv_monitor.so'), '-ldl', '-lcrypto', '-lpthread'], check=True)
    certs = work / 'certs'; certs.mkdir(); make_certs(certs)
    env = {'openssl': sp.run(['openssl', 'version', '-a'], capture_output=True, text=True).stdout, 'python': sys.version,
           'mosquitto_sha256': hashlib.sha256(BROKER.read_bytes()).hexdigest(), 'monitor_sha256': hashlib.sha256((work / 'cv_monitor.so').read_bytes()).hexdigest(),
           'mosquitto_version': sp.run([str(BROKER), '-h'], capture_output=True, text=True, env=dict(os.environ, LD_LIBRARY_PATH=str(MOSQ / 'lib'))).stdout.splitlines()[0],
           'kernel': os.uname().release, 'design_sha256': design_sha}
    (OUT / 'environment.json').write_text(json.dumps(env, indent=1))
    only = sys.argv[1:] or list(SCENARIOS)
    summary = {}
    for name in only:
        t0 = time.time(); r = run_scenario(name, SCENARIOS[name], work, certs)
        summary[name] = {'seconds': round(time.time() - t0, 1),
                         'literal': r['cboms']['literal']['report']['counts'], 'doc_aware': r['cboms']['doc_aware']['report']['counts'],
                         'loaded_libs': [l['path'] for l in r['inventory']['libraries']],
                         'mutations_correct': f"{sum(m['correct'] for m in r['mutations'])}/{len(r['mutations'])}",
                         'nonce': r['behaviour_summary']['status'], 'uses': r['behaviour_summary']['uses'], 'log_warnings': len(r['behaviour_summary']['warnings']),
                         'cross_check': f"{r['cross_check_python_ssl']['agree']}/{r['cross_check_python_ssl']['agree'] + r['cross_check_python_ssl']['disagree']}",
                         'schema_valid': all(c['schema_valid'] for c in r['cboms'].values()) and r['evidence_cbom']['schema_valid']}
        print(name, json.dumps(summary[name]), flush=True)
    (OUT / 'summary.json').write_text(json.dumps(summary, indent=1))


if __name__ == '__main__':
    main()
