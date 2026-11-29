#!/usr/bin/env python3
"""Attribution of the libssl AES-256-CBC use to TLS session-ticket protection (dose-response).

Predictions, fixed before execution (OpenSSL 3.0 defaults: 2 tickets per TLS 1.3 full handshake,
1 per TLS 1.2 full handshake when the client offers the extension; one ticket key per SSL_CTX):
  P1 completed AES-256-CBC encryptions = tickets issued (2N for N TLS 1.3, N for N TLS 1.2 handshakes)
  P2 all of them use ONE key fingerprint across distinct contexts (cross-context key reuse)
  P3 each successful resumption from a ticket adds exactly one AES-256-CBC decryption
  P4 with Options = -SessionTicket: zero AES-256-CBC operations
"""
import json, os, pathlib, signal, socket, subprocess as sp, sys, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'monitor')); sys.path.insert(0, str(ROOT / 'experiments'))
from analyse_log import analyse  # noqa: E402
from run_e2e import make_certs, free_port, wait_port, MOSQ  # noqa: E402


def run(tag, tls, n, resume, no_tickets, w, c, so):
    port = free_port(); log = w / f'{tag}.log'
    conf = w / f'{tag}.conf'
    conf.write_text(f'listener {port} 127.0.0.1\nuser root\nallow_anonymous true\ncafile {c/"ca.crt"}\ncertfile {c/"server.crt"}\nkeyfile {c/"server.key"}\ntls_version {"tlsv1.3" if tls == "1.3" else "tlsv1.2"}\n')
    env = dict(os.environ, LD_LIBRARY_PATH=str(MOSQ / 'lib'), LD_PRELOAD=str(so), CV_LOG=str(log), CV_RUN_ID=tag)
    if no_tickets:
        oc = w / f'{tag}.cnf'; oc.write_text('openssl_conf = i\n[i]\nssl_conf = s\n[s]\nsystem_default = d\n[d]\nOptions = -SessionTicket\n'); env['OPENSSL_CONF'] = str(oc)
    b = sp.Popen([str(MOSQ / 'src/mosquitto'), '-c', str(conf)], env=env, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    resumed = 0
    try:
        assert wait_port(port)
        flag = '-tls1_3' if tls == '1.3' else '-tls1_2'
        for i in range(n):  # full handshakes; keep the connection open briefly so tickets are sent and read
            sess = w / f'{tag}-{i}.sess'
            sp.run(f'(sleep 0.3) | openssl s_client -connect 127.0.0.1:{port} {flag} -CAfile {c/"ca.crt"} -sess_out {sess}', shell=True, capture_output=True, timeout=10)
        for i in range(resume):
            sess = w / f'{tag}-{i}.sess'
            r = sp.run(f'(sleep 0.3) | openssl s_client -connect 127.0.0.1:{port} {flag} -CAfile {c/"ca.crt"} -sess_in {sess}', shell=True, capture_output=True, text=True, timeout=10)
            resumed += 'Reused,' in r.stdout
    finally:
        b.send_signal(signal.SIGTERM); b.wait(timeout=10)
    a = analyse(log.read_text())
    cbc_keys = {k for k in a['cross_context_key_reuse'] if 'AES-256-CBC' in k}
    keyset = set()
    for line in log.read_text().splitlines():
        if 'CV_ALG' in line and 'AES-256-CBC' in line and 'dir=enc' in line:
            keyset.add(line.split('key=')[1].split()[0])
    return {'tag': tag, 'tls': tls, 'handshakes': n, 'resumptions_attempted': resume, 'resumed': resumed, 'no_tickets': no_tickets,
            'cbc_enc_completed': a['completed'].get('enc:AES-256-CBC@libssl.so.3', 0), 'cbc_dec_completed': a['completed'].get('dec:AES-256-CBC@libssl.so.3', 0),
            'cbc_enc_contexts': a['algorithms'].get('enc:AES-256-CBC', 0), 'distinct_cbc_enc_keys': len(keyset), 'cross_context_reuse': bool(cbc_keys), 'monitor_status': a['status'], 'integrity_errors': a['integrity_errors'],
            'log_warnings': [x for x in a['warnings'] if 'internal_iv' not in x and 'params' not in x]}


def main():
    w = pathlib.Path(tempfile.mkdtemp(prefix='cc-ticket-')); c = w / 'certs'; c.mkdir(); make_certs(c)
    so = w / 'm.so'
    sp.run(['gcc', '-O2', '-shared', '-fPIC', str(ROOT / 'monitor/cv_monitor.c'), '-o', str(so), '-ldl', '-lcrypto', '-lpthread'], check=True)
    rows = []
    for tls in ('1.3', '1.2'):
        for n in (1, 2, 4):
            rows.append(run(f't{tls}-n{n}', tls, n, 0, False, w, c, so))
        rows.append(run(f't{tls}-resume', tls, 2, 2, False, w, c, so))
        rows.append(run(f't{tls}-noticket', tls, 2, 0, True, w, c, so))
    checks = []
    for r in rows:
        per = 2 if r['tls'] == '1.3' else 1
        exp_enc = 0 if r['no_tickets'] else per * r['handshakes'] + (per * r['resumed'] if r['tls'] == '1.3' else 0)
        # TLS 1.3 resumption also issues fresh tickets (2 each); TLS 1.2 resumption with a valid ticket issues none by default
        ok = {'P1_enc_equals_tickets': r['cbc_enc_completed'] == exp_enc,
              'P2_single_key_across_contexts': r['no_tickets'] or (r['distinct_cbc_enc_keys'] == 1 and (r['handshakes'] + r['resumed'] < 2 and per == 1 or r['cross_context_reuse'])),
              'P3_dec_equals_resumptions': r['cbc_dec_completed'] == r['resumed'],
              'P4_zero_without_tickets': (not r['no_tickets']) or (r['cbc_enc_completed'] == 0 and r['cbc_dec_completed'] == 0)}
        checks.append({**r, 'expected_enc': exp_enc, 'checks': ok})
        print(r['tag'], 'enc', r['cbc_enc_completed'], '/exp', exp_enc, 'dec', r['cbc_dec_completed'], 'resumed', r['resumed'], 'keys', r['distinct_cbc_enc_keys'], 'reuse', r['cross_context_reuse'], {k: v for k, v in ok.items() if not v} or 'all predictions hold')
    out = ROOT / 'results/ticket_attribution.json'; out.write_text(json.dumps({'predictions': __doc__, 'rows': checks}, indent=1))


if __name__ == '__main__':
    main()
