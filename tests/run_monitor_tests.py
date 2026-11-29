#!/usr/bin/env python3
"""Build the v0.4 monitor and run the development API-coverage cases.
Expectations are written from OpenSSL API semantics, before looking at monitor output.
These are development tests, NOT held-out evaluation data."""
import hashlib, json, os, pathlib, subprocess as sp, sys, tempfile
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'monitor'))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from analyse_log import analyse

ROOT = pathlib.Path(__file__).resolve().parents[1]
# Cases whose ciphertext is nondeterministic by design (OpenSSL fills IV bytes randomly);
# output identity is not checked for them. (Added after the first run; monitor expectations unchanged.)
NONDETERMINISTIC = {'internal_ivgen', 'set_params_other'}
# case: (runs, expected uses, expected repetitions, expected status, required warning substring or None)
EXPECT = {
    'oneshot128': (1, 3, 0, 'no_repetition_observed', None),
    'oneshot192': (1, 3, 0, 'no_repetition_observed', None),
    'oneshot256': (1, 3, 0, 'no_repetition_observed', None),
    'oneshot256_repeat': (1, 3, 2, 'repetition_observed', None),
    'staged': (1, 1, 0, 'no_repetition_observed', None),
    'staged_split': (1, 1, 0, 'no_repetition_observed', None),
    'reuse_ctx_distinct': (1, 3, 0, 'no_repetition_observed', None),
    'reuse_ctx_same_iv': (1, 3, 2, 'repetition_observed', None),
    'chacha_repeat': (1, 2, 1, 'repetition_observed', None),
    'cipherinit_ex': (1, 1, 0, 'no_repetition_observed', None),
    'decrypt_only': (1, 0, 0, 'inconclusive', None),          # nothing to judge
    'copy_both_used': (1, 2, 1, 'repetition_observed', None),
    'internal_ivgen': (1, 0, 0, 'inconclusive', 'internal_iv'),
    'cbc': (1, 0, 0, 'inconclusive', None),                   # not an AEAD: no nonce claim
    'aad_only': (1, 1, 0, 'no_repetition_observed', None),
    'legacy_init': (1, 1, 0, 'no_repetition_observed', None),
    'multichunk': (1, 1, 0, 'no_repetition_observed', None),
    'restart_fixed_iv': (2, 2, 1, 'repetition_observed', None),  # shared secret across restarts
    'ivlen16': (1, 1, 0, 'no_repetition_observed', None),
    'threads': (1, 400, 0, 'no_repetition_observed', None),
    'fork_same_iv': (1, 2, 1, 'repetition_observed', 'no CV_END'),   # child _exit()s: its log is correctly flagged incomplete
    'set_params_other': (1, 0, 0, 'inconclusive', 'params'),
    'different_keys_same_iv': (1, 2, 0, 'no_repetition_observed', None),
    # v0.5 review counterexamples / lifecycle checks (no AEAD encryption -> nothing to judge for nonces)
    'kdf_zero_iter': (1, 0, 0, 'inconclusive', None),
    'kdf_ok': (1, 0, 0, 'inconclusive', None),
    'digest_complete': (1, 0, 0, 'inconclusive', None),
    'cbc_shared_key': (1, 0, 0, 'inconclusive', None),
    # v0.6: API-usage purpose signatures and the review's ephemeral-key counterexample
    'tls13_nonce_pattern': (1, 4, 0, 'no_repetition_observed', None),
    'random_ivs_same_ctx': (1, 4, 0, 'no_repetition_observed', None),
    'tls12_param': (1, 0, 0, 'inconclusive', 'params'),   # also reported as unsupported for nonce tracking
    'ephemeral_two_ctx': (1, 2, 0, 'no_repetition_observed', None),
}
EXTRA = {  # case: predicate on the analysis
    'kdf_zero_iter': lambda a: a['kdf'] == [] and len(a['kdf_failed']) == 1,
    'kdf_ok': lambda a: len(a['kdf']) == 1 and a['kdf'][0]['iter'] == 101,
    'digest_complete': lambda a: a['digests'].get('SHA512@cases') == 1,
    'cbc_shared_key': lambda a: a['cross_context_key_reuse'] == ['enc:AES-256-CBC@cases'] and a['completed'].get('enc:AES-256-CBC@cases') == 3,
    'tls13_nonce_pattern': lambda a: a['contexts'] == {'enc:AES-256-GCM@cases#tls13-seq-nonce': {'contexts': 1, 'done': 4}},
    'random_ivs_same_ctx': lambda a: a['contexts'] == {'enc:AES-256-GCM@cases#none': {'contexts': 1, 'done': 4}},
    'tls12_param': lambda a: list(a['contexts']) == ['enc:AES-128-GCM@cases#tls12-record'],
    'ephemeral_two_ctx': lambda a: a['cross_context_key_reuse'] == ['enc:AES-128-GCM@cases'] and 'long_term_keys' not in a,
    'oneshot128': lambda a: a['completed'].get('enc:AES-128-GCM@cases') == 3,
    'aad_only': lambda a: a['completed'].get('enc:AES-128-GCM@cases') == 1,
    'decrypt_only': lambda a: sum(a['completed'].values()) == 0 and a['algorithms'].get('dec:AES-128-GCM') == 1,
}


def main():
    t = pathlib.Path(tempfile.mkdtemp())
    so, exe = t / 'cv_monitor.so', t / 'cases'
    sp.run(['gcc', '-O2', '-Wall', '-Wextra', '-shared', '-fPIC', str(ROOT / 'monitor/cv_monitor.c'), '-o', str(so), '-ldl', '-lcrypto', '-lpthread'], check=True)
    sp.run(['gcc', '-O2', '-Wno-deprecated-declarations', str(ROOT / 'tests/cases.c'), '-o', str(exe), '-lcrypto', '-lpthread'], check=True)
    rows, ok = [], 0
    for case, (runs, eu, er, es, ew) in EXPECT.items():
        log, sec = t / f'{case}.log', t / f'{case}.secret'
        env = dict(os.environ, LD_PRELOAD=str(so), CV_LOG=str(log), CV_SECRET_FILE=str(sec), CV_RUN_ID=case)
        outs_m, outs_b = [], []
        for _ in range(runs):
            outs_b.append(sp.run([str(exe), case], capture_output=True, text=True, check=True).stdout)
            outs_m.append(sp.run([str(exe), case], capture_output=True, text=True, check=True, env=env).stdout)
        a = analyse(log.read_text())
        passed = (a['uses'] == eu and a['repetitions'] == er and a['status'] == es
                  and (ew is None or any(ew in w for w in a['warnings']))
                  and (ew is not None or not a['warnings'])
                  and (outs_m == outs_b or case in NONDETERMINISTIC)
                  and EXTRA.get(case, lambda a: True)(a))
        ok += passed
        rows.append({'case': case, 'pass': passed, 'expected': {'uses': eu, 'repetitions': er, 'status': es, 'warning': ew},
                     'observed': {k: a[k] for k in ('uses', 'repetitions', 'status', 'warnings', 'completed', 'contexts', 'algorithms', 'kdf', 'kdf_failed', 'cross_context_key_reuse', 'digests')},
                     'output_identical': outs_m == outs_b})
        print(f"{'PASS' if passed else 'FAIL'} {case}: uses={a['uses']} reps={a['repetitions']} status={a['status']} warn={len(a['warnings'])} same_out={outs_m == outs_b}")
    # review counterexample: shared library (not libssl) producing a TLS-1.3-like nonce sequence
    so_dir = t / 'payload'; so_dir.mkdir()
    sp.run(['gcc', '-shared', '-fPIC', str(ROOT / 'tests/payload_lib.c'), '-o', str(so_dir / 'libpayload.so'), '-lcrypto'], check=True)
    sp.run(['gcc', str(ROOT / 'tests/payload_driver.c'), '-o', str(so_dir / 'payload_driver'), '-L', str(so_dir), '-lpayload', '-Wl,-rpath,' + str(so_dir), '-lcrypto'], check=True)
    plog = so_dir / 'p.log'
    sp.run([str(so_dir / 'payload_driver')], check=True, env=dict(os.environ, LD_PRELOAD=str(so), CV_LOG=str(plog), CV_RUN_ID='payload'))
    pa = analyse(plog.read_text())
    from cryptoclaim import engine as _engine
    pb = _engine.behaviour_assets(pa, 'payload_driver', tls_modules=('libssl.so.3',))
    passed = (pa['contexts'] == {'enc:AES-256-GCM@libpayload.so#tls13-seq-nonce': {'contexts': 1, 'done': 4}} and pa['uses'] == 4
              and pb['alg:AES-256-GCM']['purposes'] == {'unknown'} and not pa['warnings'])
    ok += passed; total = len(EXPECT) + 1
    rows.append({'case': 'shared_library_tls13_like_nonces', 'pass': passed, 'observed': {'contexts': pa['contexts'], 'purposes': sorted(pb['alg:AES-256-GCM']['purposes']), 'observations': sorted(pb['alg:AES-256-GCM']['observations'])}})
    print(f"{'PASS' if passed else 'FAIL'} shared_library_tls13_like_nonces: purpose={sorted(pb['alg:AES-256-GCM']['purposes'])}")
    out = {'passed': ok, 'total': total, 'monitor_sha256': hashlib.sha256(so.read_bytes()).hexdigest(), 'cases': rows}
    (ROOT / 'results').mkdir(exist_ok=True)
    (ROOT / 'results/monitor_dev_tests.json').write_text(json.dumps(out, indent=2) + '\n')
    print(f'{ok}/{total} passed')
    return 0 if ok == total else 1


if __name__ == '__main__':
    sys.exit(main())
