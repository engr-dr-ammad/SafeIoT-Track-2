#!/usr/bin/env python3
"""Microbenchmark: v0.3 stress.c workload (10,000 AES-128-GCM one-shot encryptions), 9 alternating runs.
Compares no monitor, v0.3 monitor (preserved baseline), v0.6 durable and v0.6 buffered logging."""
import json, os, pathlib, statistics, subprocess as sp, tempfile, time
ROOT = pathlib.Path(__file__).resolve().parents[1]; w = pathlib.Path(tempfile.mkdtemp()); B = ROOT / 'experiments/baseline_v03'
sp.run(['gcc', '-O2', str(B / 'stress.c'), '-o', str(w / 'stress'), '-lcrypto'], check=True)
sp.run(['gcc', '-O2', '-shared', '-fPIC', str(B / 'monitor.c'), '-o', str(w / 'm03.so'), '-ldl', '-lcrypto'], check=True)
sp.run(['gcc', '-O2', '-shared', '-fPIC', str(ROOT / 'monitor/cv_monitor.c'), '-o', str(w / 'm04.so'), '-ldl', '-lcrypto', '-lpthread'], check=True)
data = ''.join(f'1 {j} {j} 0\n' for j in range(10000)); log = w / 'b.log'
cfg = {'bare': {}, 'v03': {'LD_PRELOAD': str(w / 'm03.so')}, 'v06_durable': {'LD_PRELOAD': str(w / 'm04.so'), 'CV_LOG': str(log)},
       'v06_buffered': {'LD_PRELOAD': str(w / 'm04.so'), 'CV_LOG': str(log), 'CV_BUFFERED': '1'}}
res = {k: [] for k in cfg}
for r in range(9):
    for k, e in (list(cfg.items()) if r % 2 == 0 else list(reversed(cfg.items()))):
        if log.exists(): log.unlink()
        t = time.perf_counter(); sp.run([str(w / 'stress')], input=data, capture_output=True, text=True, env=dict(os.environ, **e), check=True); res[k].append(time.perf_counter() - t)
med = {k: statistics.median(v) for k, v in res.items()}
out = {k: {'median_s': round(v, 4), 'ratio_vs_bare': round(v / med['bare'], 2), 'us_per_op_added': round((v - med['bare']) / 10000 * 1e6, 2)} for k, v in med.items()}
(ROOT / 'results/overhead.json').write_text(json.dumps({'runs': 9, 'ops': 10000, 'note': 'includes process start; v0.3 stress.c workload', 'results': out, 'raw': res}, indent=1))
print(json.dumps(out, indent=1))
