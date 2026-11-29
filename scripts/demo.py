#!/usr/bin/env python3
"""Demonstration for the pitch video (~15 s after the Mosquitto build).

Parts 1 and 2 are executed LIVE. Part 3 is NOT executed: it displays RECORDED results of
experiments/version_change.py (three Mosquitto release builds) and is labelled as such on screen.

1. A broker configured as 'TLS 1.2 with two GCM suites' and the CBOM a careful engineer would
   write for it (documentation-aware). CryptoClaim verifies the CBOM against the running broker.
2. A synthetic MQTT device whose AES-GCM nonce counter restarts at every boot.
3. RECORDED, not live: the stored release-upgrade results (same CBOM, three Mosquitto releases).
"""
import hashlib, json, os, pathlib, subprocess as sp, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / 'experiments', ROOT / 'monitor'): sys.path.insert(0, str(p))
B, R, D = '\033[1m', '\033[0m', '\033[2m'


def step(t): print(f'\n{B}== {t}{R}')


def main():
    import run_e2e
    step('1/3  LIVE: verify a CBOM against a running Mosquitto broker')
    print(f"{D}mosquitto.conf:  tls_version tlsv1.2  |  ciphers ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384{R}")
    scratch = pathlib.Path(tempfile.mkdtemp(prefix='cc-demo-'))   # the demo never overwrites recorded results
    run_e2e.OUT = scratch / 'demo'; run_e2e.OUT.mkdir(parents=True, exist_ok=True)
    work = pathlib.Path(tempfile.mkdtemp(prefix='cc-demo-'))
    sp.run(['gcc', '-O2', '-shared', '-fPIC', str(ROOT / 'monitor/cv_monitor.c'), '-o', str(work / 'cv_monitor.so'), '-ldl', '-lcrypto', '-lpthread'], check=True)
    certs = work / 'certs'; certs.mkdir(); run_e2e.make_certs(certs)
    r = run_e2e.run_scenario('demo_S1', run_e2e.SCENARIOS['S1_min12_gcm'], work, certs)
    rep = r['cboms']['doc_aware']['report']
    decl = r['cboms']['doc_aware']['declared']
    print(f"CBOM declares {len(decl)} assets (protocols, suites, groups, signature schemes, certificate).")
    print(f"Evidence: {len(r['deployment_records'])} controlled TLS probes, {r['behaviour_summary']['uses']} monitored AEAD encryptions, "
          f"loaded libs: {', '.join(pathlib.Path(l['path']).name for l in r['inventory']['libraries'])}")
    c = rep['counts']
    print(f"Verdicts: SUPPORTED {c.get('SUPPORTED', 0)}  UNDECLARED {c.get('UNDECLARED', 0)}  CONTRADICTED {c.get('CONTRADICTED', 0)}  "
          f"UNVERIFIED {c.get('UNVERIFIED', 0)}  UNATTRIBUTED {c.get('UNATTRIBUTED', 0)}  EXPLAINED {c.get('EXPLAINED', 0)}")
    for x in rep['assets']:
        if x['verdict'] == 'UNDECLARED':
            print(f"  {B}UNDECLARED{R} {x['asset']}  (from {', '.join(sorted(r['behaviour_assets'][x['asset']]['callers']))}; "
                  f"purpose {', '.join(x['purposes'])})")
            for why in x['reasons']: print(f"     - {why}")
    print(f"{D}Recorded controlled experiment (Table 4): these AES-256-CBC operations are TLS session-ticket protection (two encryptions per full TLS 1.3 handshake).{R}")

    step('2/3  LIVE: device with a nonce counter that restarts at boot (3 boots x 10 MQTT messages)')
    out = sp.run([sys.executable, str(ROOT / 'experiments/run_device.py')], capture_output=True, text=True, env=dict(os.environ, CC_DEVICE_OUT=str(scratch / 'device'))).stdout
    for line in out.splitlines():
        if 'counter_ram' in line or 'counter_persisted' in line: print('  ' + line)

    step('3/3  RECORDED RESULTS (not run live): same CBOM, newer releases')
    vc = ROOT / 'results/version_change/summary.json'
    if vc.exists():
        print(f"{D}Recorded output of experiments/version_change.py, shown unchanged from {vc.relative_to(ROOT)} "
              f"(sha256 {hashlib.sha256(vc.read_bytes()).hexdigest()[:16]}); building three releases takes minutes, so it is not re-run here.{R}")
        for n, x in json.loads(vc.read_text()).items():
            it = x['vs_manufacturer_cbom']['attributes'].get('kdf:PBKDF2-HMAC-SHA512|iterations', {}).get('status')
            d = ', '.join(f'{a} {b}' for a, b in x['vs_manufacturer_cbom']['discrepancies']) or 'no TLS change'
            print(f"  Mosquitto {x['mosquitto']:6} {x['password_file']:6}{' +policy' if x['policy'] else '        '}  PBKDF2 iterations {x['observed_iterations'][0]:>6}  "
                  f"iterations claim {it:9}  {d}")
        print(f"{D}101 iterations is a known weakness (Trail of Bits/OSTIF audit, 2023); 2.1.3 raised the default to 20,000.\n"
              f"CryptoClaim shows that an upgraded broker with carried-over password records still verifies passwords with 101.{R}")
    else:
        print('  (run experiments/version_change.py first)')


if __name__ == '__main__':
    main()
