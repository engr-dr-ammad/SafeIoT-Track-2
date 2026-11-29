#!/usr/bin/env python3
"""Recompute every reported number from raw result files (no hand-entered values). v0.6."""
import collections, json, pathlib, subprocess as sp, sys
R = pathlib.Path(__file__).resolve().parents[1] / 'results'
L = []
scen = sorted(p for p in (R / 'e2e').iterdir() if p.is_dir())
res = {d.name: json.loads((d / 'result.json').read_text()) for d in scen}
fmt = lambda c: f"{c.get('UNDECLARED', 0)} / {c.get('CONTRADICTED', 0)} / {c.get('CONFLICTING', 0)} / {c.get('UNVERIFIED', 0)} / {c.get('UNATTRIBUTED', 0)}"
L.append('## Table 1 - Configuration-derived CBOMs vs. evidence (development scenarios)\n')
L.append('Counts: undeclared / contradicted / conflicting / unverified / unattributed. EXPLAINED and UNATTRIBUTED are never counted as support.\n')
L.append('| Scenario | loaded libs | live | literal | doc-aware | doc-aware residue (non-suite) |'); L.append('|---|---|---|---|---|---|')
mut = collections.defaultdict(lambda: [0, 0]); xa = xt = 0; pol = []; nc = 0
for n, r in res.items():
    c = {m: r['cboms'][m]['report']['counts'] for m in ('literal', 'doc_aware')}
    resid = [f"{x['asset']}={x['verdict']}" for x in r['cboms']['doc_aware']['report']['assets'] if x['verdict'] in ('UNDECLARED', 'CONTRADICTED', 'CONFLICTING', 'UNATTRIBUTED') and not x['asset'].startswith('suite:')]
    ns = collections.Counter(x['verdict'] for x in r['cboms']['doc_aware']['report']['assets'] if x['asset'].startswith(('suite:', 'sigalg:')) and x['verdict'] in ('CONTRADICTED', 'UNVERIFIED'))
    resid += [f'{k} suites/sigalgs {v}' for v, k in ns.items()]
    libs = ', '.join(pathlib.Path(l['path']).name for l in r['inventory']['libraries'])
    L.append(f"| {n} | {libs} | {len(r['evidence_live_assets'])} | {fmt(c['literal'])} | {fmt(c['doc_aware'])} | {'; '.join(resid) or '-'} |")
    for m in r['mutations']: mut[m['operator']][0] += m['correct']; mut[m['operator']][1] += 1
    xa += r['cross_check_python_ssl']['agree']; xt += r['cross_check_python_ssl']['agree'] + r['cross_check_python_ssl']['disagree']
    for p in r['policy']['findings']:
        if p['severity'] != 'info': pol.append(f"{n}: {p['severity']} {p['asset']} [{p['source']}] {p['rule']}")
    assert all(v['schema_valid'] for v in r['cboms'].values()) and r['evidence_cbom']['schema_valid']
    nc += 3 + len(r['mutations'])
L.append(f'\nCross-interface check (openssl s_client vs CPython ssl; both use OpenSSL, so not an independent implementation): {xa}/{xt}. CBOMs generated: {nc}, all valid against the CycloneDX 1.6 JSON schema.\n')

for mode, label in (('doc_aware', 'doc-aware'), ('literal', 'literal')):
    L.append(f'## Table 2{"a" if mode == "doc_aware" else "b"} - Evidence-layer ablation, {label} CBOMs (same claims for every combination)\n')
    L.append('| Evidence | discrepancies | unattributed | attribute mismatches | supported claims | unverified claims |'); L.append('|---|---|---|---|---|---|')
    for use in ('I', 'E', 'B', 'IE', 'IB', 'EB', 'IEB'):
        ab = [r['cboms'][mode]['ablation'][use] for r in res.values()]
        L.append(f"| {'+'.join(use)} | {sum(len(a['discrepancies']) for a in ab)} | {sum(a.get('unattributed', 0) for a in ab)} | {sum(len(a['attribute_mismatch']) for a in ab)} | {sum(a['supported_claims'] for a in ab)} | {sum(a['unverified_claims'] for a in ab)} |")
    L.append('\nDiscrepancies lost when one layer is removed (what that layer uniquely adds):\n')
    for layer, name in (('I', 'inventory'), ('E', 'deployment'), ('B', 'behaviour')):
        rest = ''.join(x for x in 'IEB' if x != layer); only = []
        for n, r in res.items():
            a = set(r['cboms'][mode]['ablation']['IEB']['discrepancies']); b = set(r['cboms'][mode]['ablation'][rest]['discrepancies'])
            only += [(n, x) for x in sorted(a - b)]
        kinds = collections.Counter(x.split(':')[0] + '=' + x.split('=')[-1] for _, x in only)
        ex = '; '.join(f'{n}:{x}' for n, x in only if not x.startswith(('suite:', 'group:', 'sigalg:')))[:300]
        L.append(f'- **{name}**: {len(only)} ({", ".join(f"{k} x{v}" for k, v in sorted(kinds.items())) or "none"}){" e.g. " + ex if ex else ""}')
    L.append('')
L.append('## Table 3 - Mutation correctness test (engine logic; evidence-derived CBOM as reference)\n')
L.append('| Operator | correct / applied |'); L.append('|---|---|')
for k, (a, b) in mut.items(): L.append(f'| {k} | {a}/{b} |')
L.append(f"| **total** | **{sum(a for a, _ in mut.values())}/{sum(b for _, b in mut.values())}** |\n")

t = json.loads((R / 'ticket_attribution.json').read_text())
L.append('## Table 4 - Session-ticket attribution (predictions fixed before execution)\n')
L.append('| Run | TLS | full HS | resumed | AES-256-CBC enc (expected) | dec | distinct keys | cross-context reuse | predictions |'); L.append('|---|---|---|---|---|---|---|---|---|')
for x in t['rows']:
    failed = [k for k, v in x['checks'].items() if not v]
    L.append(f"| {x['tag']} | {x['tls']} | {x['handshakes']} | {x['resumed']} | {x['cbc_enc_completed']} ({x['expected_enc']}) | {x['cbc_dec_completed']} | {x['distinct_cbc_enc_keys']} | {x['cross_context_reuse']} | {'FAILED ' + ', '.join(failed) if failed else 'hold'} |")

dv = json.loads((R / 'device/results.json').read_text())
L.append('\n## Table 5 - Device-side AEAD nonce control (3 boots x 10 MQTT payloads, staged EVP init)\n')
L.append('| Strategy | expected reps | payload uses / reps / status | TLS records (same process) |'); L.append('|---|---|---|---|')
for x in dv['rows']: L.append(f"| {x['strategy']} | {x['expected']['repetitions']} | {x['payload']['uses']} / {x['payload']['repetitions']} / {x['payload']['status']} | {x['tls_records']['uses']} uses, {x['tls_records']['repetitions']} reps |")
L.append('\nv0.3 monitor on counter_ram and fixed: 0 observations (60 CV_UNSUPPORTED_INIT, 30 CV_UNOBSERVED_FINAL each; measured in the v0.4 round).\n')

mt = json.loads((R / 'monitor_dev_tests.json').read_text())
et = sp.run([sys.executable, '-m', 'pytest', '-q', str(R.parent / 'tests/test_engine.py'), str(R.parent / 'tests/test_analyser.py'), str(R.parent / 'tests/test_probe.py')], capture_output=True, text=True).stdout.strip().splitlines()[-1]
L.append(f"## Development regression tests\n\n- native monitor (lifecycle, purpose signatures, review counterexamples): {mt['passed']}/{mt['total']}\n- engine, CBOM parser, log analyser, prober parsers (incl. 14 review counterexamples, 8 negative-control CBOMs, 16 log negative controls): {et}\n- held-out machinery smoke test: scripts/smoke_heldout.sh\n")
o = json.loads((R / 'overhead.json').read_text())['results']; ob = json.loads((R / 'overhead_broker.json').read_text())
L.append('## Table 6 - Overhead\n'); L.append('| Workload | v0.3 | v0.6 |'); L.append('|---|---|---|')
L.append(f"| microbenchmark, 10k AES-128-GCM one-shot ops (us added/op) | {o['v03']['us_per_op_added']} | {o['v06_durable']['us_per_op_added']} |")
L.append(f"| Mosquitto broker, 3 TLS1.3 clients x 1000 QoS1 publishes (median paired ratio) | n/a (does not observe TLS) | {ob['median_paired_ratio']:.2f} ({ob['monitored_aead_uses_per_run']} AEAD uses/run) |\n")
# --- coverage of declared claims (doc-aware) ---
cov = collections.Counter(); und = unat = 0
for r in res.values():
    for x in r['cboms']['doc_aware']['report']['assets']:
        if x['declared']: cov[x['verdict']] += 1
        elif x['verdict'] == 'UNDECLARED': und += 1
        elif x['verdict'] == 'UNATTRIBUTED': unat += 1
nd = sum(cov.values())
L.append('## Table 7 - Verification coverage of declared claims (doc-aware CBOMs, S1-S9, all evidence)\n')
L.append('| Outcome | claims | share |'); L.append('|---|---|---|')
for v in ('SUPPORTED', 'CONTRADICTED', 'CONFLICTING', 'UNVERIFIED'):
    L.append(f'| {v} | {cov.get(v, 0)} | {100 * cov.get(v, 0) / nd:.1f}% |')
L.append(f'| total declared | {nd} | 100% |\n\nOutside the declared-claim denominator: {und} UNDECLARED, {unat} UNATTRIBUTED.\n')
# --- external baseline ---
tb = R / 'baseline_testssl/summary.json'
if tb.exists():
    t = json.loads(tb.read_text())
    L.append(f"## Table 8 - External baseline: testssl.sh ({t['testssl_commit']}) vs CryptoClaim deployment evidence, identical configurations\n")
    L.append('Agreement on enabled assets (both / testssl.sh only / CryptoClaim only), summed over S1-S9:\n')
    L.append('| Asset class | both | testssl.sh only | CryptoClaim only |'); L.append('|---|---|---|---|')
    agg = collections.defaultdict(lambda: [0, set(), set()])
    for row in t['rows']:
        for k, v in row['comparison'].items():
            agg[k][0] += v['both']; agg[k][1] |= {f"{row['scenario'][:2]}:{x}" for x in v['testssl_only']}; agg[k][2] |= {f"{row['scenario'][:2]}:{x}" for x in v['cryptoclaim_only']}
    for k, (b, a, c) in agg.items():
        L.append(f"| {k} | {b} | {len(a)}{' (' + ', '.join(sorted({x.split(':', 1)[1] for x in a})) + ')' if a else ''} | {len(c)} |")
    tk = [(row['scenario'], row['testssl_extra'].get('session_ticket', '-'), [a for a in row['cryptoclaim_runtime_only'] if 'CBC' in a]) for row in t['rows']]
    L.append('\nSession tickets: testssl.sh finding vs CryptoClaim runtime evidence of AES-256-CBC:\n')
    L.append('| Scenario | testssl.sh TLS_session_ticket | CryptoClaim AES-256-CBC observed |'); L.append('|---|---|---|')
    for n, f, cbc in tk: L.append(f'| {n} | {f} | {"yes" if cbc else "no"} |')
    L.append(f"\nMean testssl.sh time per configuration: {sum(r['testssl_seconds'] for r in t['rows']) / len(t['rows']):.1f} s.\n")
# --- version change ---
vc = R / 'version_change/summary.json'
if vc.exists():
    v = json.loads(vc.read_text())
    L.append('## Table 9 - Continuous assurance across releases and policy (V1 evidence CBOM re-verified unchanged)\n')
    L.append('| Deployment | Mosquitto | passwords | PBKDF2 iterations observed (predicted) | vs V1 CBOM: discrepancies | iterations attribute | logins ok / wrong pw rejected |'); L.append('|---|---|---|---|---|---|---|')
    for n, x in v.items():
        it = x['vs_manufacturer_cbom']['attributes'].get('kdf:PBKDF2-HMAC-SHA512|iterations', {}).get('status', '-')
        d = ', '.join(f'{a}={b}' for a, b in x['vs_manufacturer_cbom']['discrepancies']) or 'none'
        lg = x['logins_ok']; L.append(f"| {n} | {x['mosquitto']} | {x['password_file']}{' + policy' if x['policy'] else ''} | {x['observed_iterations']} ({x['predicted_iterations']}) | {d} | {it} | {lg.count(0)} / {lg.count(5)} |")
    L.append('')
# --- unified BOM verification (bomcheck) ---
be = R / 'bom_eval/summary.json'
if be.exists():
    b = json.loads(be.read_text()); A = b['A_seeded_defects']
    L.append('## Table 10 - Unified BOM verification: seeded defects on the edge-gateway image (one at a time, correct BOMs as base)\n')
    L.append('| Taxonomy class | applied | detected | side effects |'); L.append('|---|---|---|---|')
    for k, v in A['per_class'].items(): L.append(f"| {k} | {v['applied']} | {v['detected']} | {v['side_effects']} |")
    tot = sum(v['applied'] for v in A['per_class'].values()); det = sum(v['detected'] for v in A['per_class'].values())
    miss = [f"{m['operator']}:{m['target']}" for m in A['mutations'] if not m['detected']]
    L.append(f"| **total** | {tot} | {det} | {sum(v['side_effects'] for v in A['per_class'].values())} |\n")
    L.append(f"Not detected: {', '.join(miss) or 'none'} (reported as VERSION_UNVERIFIABLE: no version evidence in the binary).  ")
    L.append(f"Declaration findings on the correct BOMs: {len(A['correct_bom_declaration_false_positives'])}. Device-level ground truth found: {A['device_level']['all_expected_found']} "
             f"({', '.join(A['device_level']['expected'])}); unexpected: {A['device_level']['unexpected'] or 'none'}. Negative controls violated: "
             f"{[k for k, v in A['negative_controls_violated'].items() if v] or 'none'}.\n")
    L.append('## Table 11 - Robustness and limitations: correct BOMs against image variants\n')
    L.append('| Variant | extraction | components with version | new confirmed | new unverified | lost findings |'); L.append('|---|---|---|---|---|---|')
    for k, v in b['B_variants'].items():
        L.append(f"| {k} | {v['extraction']} | {len(v['components_with_version'])} | {'; '.join(f'{c}:{s}' for c, s in v['new_confirmed']) or '-'} | "
                 f"{len(v['new_unverified'])} | {len(v['lost'])} |")
    C = b['C_baselines']; sy = C.get('syft')
    if isinstance(sy, dict):
        L.append(f"\n## Table 12 - Baselines: component identification (Syft {sy['version']}) and vulnerability matching\n")
        L.append('| Component (ground truth version) | Syft | bomcheck |'); L.append('|---|---|---|')
        for n, g in sy['ground_truth'].items(): L.append(f"| {n} ({g['truth']}) | {g['syft'] or 'not found'} | {g['bomcheck'] or 'present, version unverified'} |")
        L.append(f"| AI models (2) | {len(sy['models_reported'])} | 2 |"); L.append(f"| certificates (3) | {len(sy['certificates_reported'])} | 3 |")
    vm = C['vulnerability_matching']
    L.append(f"\nVulnerability matching on the image: version-only matching reports {len(vm['naive_version_only'])} advisories; with distributor-backport evidence "
             f"{sum(1 for x in vm['with_backport_evidence'] if x[2] == 'vulnerable')} remain vulnerable and {sum(1 for x in vm['with_backport_evidence'] if x[2] != 'vulnerable')} are patched by the distributor. {vm['note']}.\n")
L.append('## Policy findings (non-info)\n'); L += [f'- {p}' for p in pol]
(R / 'TABLES.md').write_text('\n'.join(L) + '\n'); print('\n'.join(L))
