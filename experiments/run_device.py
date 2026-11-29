#!/usr/bin/env python3
"""Device-side positive control: AEAD nonce reuse across simulated reboots on a real MQTT/TLS path.
Expected values are fixed before execution. This is a development demonstration authored by the
tool developers, not held-out evidence of detection accuracy."""
import hashlib, json, os, pathlib, signal, socket, subprocess as sp, sys, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'monitor'))
from analyse_log import analyse  # noqa: E402

MOSQ = pathlib.Path(os.environ.get('MOSQUITTO_SRC', str(pathlib.Path(__file__).resolve().parents[1] / '.work/mosquitto')))
BOOTS, MSGS = 3, 10
EXPECT = {  # strategy: (payload uses, repetitions, status)
    'random': (BOOTS * MSGS, 0, 'no_repetition_observed'),
    'counter_persisted': (BOOTS * MSGS, 0, 'no_repetition_observed'),
    'counter_ram': (BOOTS * MSGS, (BOOTS - 1) * MSGS, 'repetition_observed'),
    'fixed': (BOOTS * MSGS, BOOTS * MSGS - 1, 'repetition_observed'),
}


def main():
    out = pathlib.Path(os.environ.get('CC_DEVICE_OUT', str(ROOT / 'results/device'))); out.mkdir(parents=True, exist_ok=True)  # demo.py writes elsewhere
    (out / 'design.json').write_text(json.dumps({'boots': BOOTS, 'messages': MSGS, 'expect': EXPECT}, indent=1))
    w = pathlib.Path(tempfile.mkdtemp(prefix='cc04dev-'))
    so, exe = w / 'cv_monitor.so', w / 'device_client'
    sp.run(['gcc', '-O2', '-shared', '-fPIC', str(ROOT / 'monitor/cv_monitor.c'), '-o', str(so), '-ldl', '-lcrypto', '-lpthread'], check=True)
    sp.run(['gcc', '-O2', str(ROOT / 'experiments/device_client.c'), '-I', str(MOSQ / 'include'), str(MOSQ / 'lib/libmosquitto.so.1'), '-Wl,-rpath,' + str(MOSQ / 'lib'), '-lcrypto', '-o', str(exe)], check=True)
    c = w / 'certs'; c.mkdir()
    sp.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', c / 'ca.key', '-out', c / 'ca.crt', '-days', '30', '-subj', '/CN=Device CA'], check=True, capture_output=True)
    sp.run(['openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', c / 's.key', '-out', c / 's.csr', '-subj', '/CN=localhost'], check=True, capture_output=True)
    (c / 'ext').write_text('subjectAltName=DNS:localhost\n')
    sp.run(['openssl', 'x509', '-req', '-in', c / 's.csr', '-CA', c / 'ca.crt', '-CAkey', c / 'ca.key', '-CAcreateserial', '-out', c / 's.crt', '-days', '30', '-extfile', c / 'ext'], check=True, capture_output=True)
    with socket.socket() as s: s.bind(('127.0.0.1', 0)); port = s.getsockname()[1]
    (w / 'b.conf').write_text(f'listener {port} 127.0.0.1\nuser root\nallow_anonymous true\ncafile {c/"ca.crt"}\ncertfile {c/"s.crt"}\nkeyfile {c/"s.key"}\n')
    broker = sp.Popen([str(MOSQ / 'src/mosquitto'), '-c', str(w / 'b.conf')], env=dict(os.environ, LD_LIBRARY_PATH=str(MOSQ / 'lib')), stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    time.sleep(0.5)
    rows = []
    try:
        for strat, (eu, er, es) in EXPECT.items():
            log, sec, state = w / f'{strat}.log', w / f'{strat}.secret', w / f'{strat}.flash'
            env = dict(os.environ, LD_LIBRARY_PATH=str(MOSQ / 'lib'), LD_PRELOAD=str(so), CV_LOG=str(log), CV_SECRET_FILE=str(sec), CV_RUN_ID=strat)
            rcs = [sp.run([str(exe), strat, str(port), str(c / 'ca.crt'), str(state), str(MSGS)], env=env, timeout=30).returncode for _ in range(BOOTS)]
            payload = analyse(log.read_text(), caller='device_client')
            tls = analyse(log.read_text(), caller='libssl.so.3')
            ok = all(r == 0 for r in rcs) and (payload['uses'], payload['repetitions'], payload['status']) == (eu, er, es)
            rows.append({'strategy': strat, 'boot_rc': rcs, 'expected': {'uses': eu, 'repetitions': er, 'status': es},
                         'payload': {k: payload[k] for k in ('uses', 'repetitions', 'status', 'warnings', 'completed')},
                         'tls_records': {k: tls[k] for k in ('uses', 'repetitions', 'status', 'completed')}, 'correct': ok})
            print(f"{'PASS' if ok else 'FAIL'} {strat}: payload uses={payload['uses']} reps={payload['repetitions']} {payload['status']} | TLS records uses={tls['uses']} reps={tls['repetitions']}")
    finally:
        broker.send_signal(signal.SIGTERM); broker.wait(timeout=10)
    (out / 'results.json').write_text(json.dumps({'monitor_sha256': hashlib.sha256(so.read_bytes()).hexdigest(), 'rows': rows}, indent=1))


if __name__ == '__main__':
    main()
