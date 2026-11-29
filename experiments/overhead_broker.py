#!/usr/bin/env python3
"""Broker-level overhead: wall time for 3 TLS 1.3 clients x 1000 QoS1 publishes, broker with/without monitor.
7 alternating paired runs; includes connection setup. Loopback, single host."""
import json, os, pathlib, signal, socket, statistics, subprocess as sp, sys, tempfile, time
ROOT = pathlib.Path(__file__).resolve().parents[1]; MOSQ = pathlib.Path(os.environ.get('MOSQUITTO_SRC', str(ROOT / '.work/mosquitto')))
w = pathlib.Path(tempfile.mkdtemp()); so = w / 'm.so'
sp.run(['gcc', '-O2', '-shared', '-fPIC', str(ROOT / 'monitor/cv_monitor.c'), '-o', str(so), '-ldl', '-lcrypto', '-lpthread'], check=True)
sys.path.insert(0, str(ROOT / 'experiments')); sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / 'monitor'))
from run_e2e import make_certs  # noqa: E402
C = w / 'certs'; C.mkdir(); make_certs(C)
def run(monitor):
    with socket.socket() as s: s.bind(('127.0.0.1', 0)); port = s.getsockname()[1]
    (w / 'b.conf').write_text(f'listener {port} 127.0.0.1\nuser root\nallow_anonymous true\ncafile {C/"ca.crt"}\ncertfile {C/"server.crt"}\nkeyfile {C/"server.key"}\n')
    env = dict(os.environ, LD_LIBRARY_PATH=str(MOSQ / 'lib'))
    if monitor: env.update(LD_PRELOAD=str(so), CV_LOG=str(w / 'm.log'))
    b = sp.Popen([str(MOSQ / 'src/mosquitto'), '-c', str(w / 'b.conf')], env=env, stdout=sp.DEVNULL, stderr=sp.DEVNULL); time.sleep(0.4)
    cenv = dict(os.environ, LD_LIBRARY_PATH=str(MOSQ / 'lib')); t = time.perf_counter()
    ps = [sp.Popen([str(MOSQ / 'client/mosquitto_pub'), '-h', 'localhost', '-p', str(port), '--cafile', str(C / 'ca.crt'), '-t', 'x', '-m', 'reading-0123456789', '--repeat', '1000', '--repeat-delay', '0', '-q', '1'], env=cenv) for _ in range(3)]
    rc = [p.wait() for p in ps]; dt = time.perf_counter() - t
    b.send_signal(signal.SIGTERM); b.wait()
    uses = (w / 'm.log').read_text().count('CV_USE') if monitor else 0
    if monitor: (w / 'm.log').unlink()
    assert rc == [0, 0, 0]; return dt, uses
pairs = []
for i in range(7):
    order = [False, True] if i % 2 == 0 else [True, False]; r = {}
    for m in order: r['monitor' if m else 'bare'], u = run(m); r.setdefault('uses', u) if m else None
    pairs.append(r)
res = {'bare_median_s': statistics.median(p['bare'] for p in pairs), 'monitor_median_s': statistics.median(p['monitor'] for p in pairs),
       'median_paired_ratio': statistics.median(p['monitor'] / p['bare'] for p in pairs), 'monitored_aead_uses_per_run': pairs[0].get('uses'), 'pairs': pairs}
(ROOT / 'results/overhead_broker.json').write_text(json.dumps(res, indent=1)); print(json.dumps({k: v for k, v in res.items() if k != 'pairs'}, indent=1))
