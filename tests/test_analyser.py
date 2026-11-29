"""Log-analyser negative controls (synthetic logs; development tests). Includes the v0.5 review cases."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'monitor'))
from analyse_log import analyse
T, U = 'a' * 64, 'b' * 64
K = 'k' * 0 + '0123456789abcdef'
def use(run, pid, seq, tok=T, ctx=1): return f'{run} {pid} {seq} CV_USE cipher=AES-128-GCM ivlen=12 ctx={ctx} key={K} caller=x token={tok}'
def start(run, pid, secret='shared'): return f'{run} {pid} 0 CV_START v0.6 secret={secret} openssl=OpenSSL 3.0.13 30 Jan 2024'
def end(run, pid, seq, uses, done=0, ctxs=0): return f'{run} {pid} {seq} CV_END uses={uses} done={done} ctxs={ctxs} write_errors=0'

def test_clean_single_use():
    a = analyse('\n'.join([start('r', 1), use('r', 1, 1), end('r', 1, 2, 1)]))
    assert a['status'] == 'no_repetition_observed' and not a['warnings']
def test_end_counter_mismatch_is_integrity_failure():          # review case A
    a = analyse('\n'.join([start('r', 1), use('r', 1, 1), end('r', 1, 2, 2)]))
    assert a['status'] == 'integrity_failure' and any('CV_END uses=2' in w for w in a['integrity_errors'])
def test_mixed_runs_never_compared():                          # review case B
    a = analyse('\n'.join([start('r', 1), use('r', 1, 1), end('r', 1, 2, 1), start('s', 2), use('s', 2, 1), end('s', 2, 2, 1)]))
    assert a['status'] == 'integrity_failure' and a['repetitions'] == 0
def test_malformed_token_rejected():
    a = analyse('\n'.join([start('r', 1), use('r', 1, 1, 'zz'), use('r', 1, 2, 'zz'), end('r', 1, 3, 2)]))
    assert a['status'] == 'integrity_failure' and a['repetitions'] == 0
def test_process_secrets_are_separate_domains():
    a = analyse('\n'.join([start('r', 1, 'process'), use('r', 1, 1), end('r', 1, 2, 1), start('r', 2, 'process'), use('r', 2, 1), end('r', 2, 2, 1)]))
    assert a['repetitions'] == 0 and a['token_domains'] == 2
def test_shared_secret_same_run_compares_across_processes():
    a = analyse('\n'.join([start('r', 1), use('r', 1, 1), end('r', 1, 2, 1), start('r', 2), use('r', 2, 1), end('r', 2, 2, 1)]))
    assert a['status'] == 'repetition_observed' and a['repetitions'] == 1
def test_forked_child_inherits_parent_domain():
    a = analyse('\n'.join([start('r', 1, 'process'), use('r', 1, 1), end('r', 1, 2, 1), 'r 2 0 CV_FORK parent=1', use('r', 2, 1)]))
    assert a['repetitions'] == 1 and a['status'] == 'repetition_observed' and any('no CV_END' in w for w in a['coverage_warnings'])
def test_truncated_log_is_inconclusive_not_negative():
    a = analyse('\n'.join([start('r', 1), use('r', 1, 1)]))
    assert a['status'] == 'inconclusive'
def test_sequence_gap_is_integrity_failure():
    a = analyse('\n'.join([start('r', 1), use('r', 1, 2), end('r', 1, 3, 1)]))
    assert a['status'] == 'integrity_failure'
def test_missing_required_field_is_integrity_failure():
    a = analyse('\n'.join([start('r', 1), f'r 1 1 CV_USE cipher=AES-128-GCM ctx=1 key={K} caller=x token={T}', end('r', 1, 2, 1)]))
    assert a['status'] == 'integrity_failure'
def test_ctx_counts_must_match_end():
    a = analyse('\n'.join([start('r', 1), f'r 1 1 CV_CTX dir=enc cipher=AES-256-CBC ctx=1 key={K} caller=libssl.so.3 done=3 epochs=1 sig=none', end('r', 1, 2, 0, done=2, ctxs=1)]))
    assert a['status'] == 'integrity_failure'
def test_cross_context_reuse_is_reported_as_reuse_only():
    lines = [start('r', 1)] + [f'r 1 {i} CV_ALG dir=enc cipher=AES-128-GCM ctx={i} key={K} caller=ephemeral' for i in (1, 2)] + [end('r', 1, 3, 0)]
    a = analyse('\n'.join(lines)); assert a['cross_context_key_reuse'] == ['enc:AES-128-GCM@ephemeral'] and 'long_term_keys' not in a

# --- v0.6 final-review controls ---
def test_non_numeric_kdf_iter_is_integrity_failure_not_exception():
    a = analyse('\n'.join([start('r', 1), 'r 1 1 CV_KDF alg=PBKDF2-HMAC md=SHA512 iter=bad saltlen=16 keylen=32 ok=1 caller=x', end('r', 1, 2, 0)]))
    assert a['status'] == 'integrity_failure' and a['kdf'] == []
def test_event_after_end_is_integrity_failure():
    a = analyse('\n'.join([start('r', 1), end('r', 1, 1, 0), 'r 1 2 CV_KDF alg=PBKDF2-HMAC md=SHA512 iter=101 saltlen=16 keylen=32 ok=1 caller=x']))
    assert a['status'] == 'integrity_failure'
def test_first_event_must_be_start():
    a = analyse('\n'.join([use('r', 1, 0), end('r', 1, 1, 1)]))
    assert a['status'] == 'integrity_failure'
def test_invalid_ok_flag_rejected():
    a = analyse('\n'.join([start('r', 1), 'r 1 1 CV_KDF alg=PBKDF2-HMAC md=SHA512 iter=101 saltlen=16 keylen=32 ok=yes caller=x', end('r', 1, 2, 0)]))
    assert a['status'] == 'integrity_failure'
