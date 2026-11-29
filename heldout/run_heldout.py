#!/usr/bin/env python3
"""Run the frozen held-out scenarios and compare CryptoClaim's verdicts with the authors' labels.

Uses exactly the scenario pipeline of experiments/run_e2e.py (same broker setup, inventory of the
running broker, controlled probing, monitor, reconciliation interface). Refuses to run if any part
of the freeze manifest differs. Labels are never modified; disagreements are written for
adjudication according to heldout/PROTOCOL.md.

Usage: run_heldout.py [--scenarios DIR] [--frozen FILE] [--out DIR]
"""
import argparse, collections, json, pathlib, subprocess as sp, sys, tempfile
H = pathlib.Path(__file__).resolve().parent; ROOT = H.parent
for p in (ROOT, ROOT / 'experiments', ROOT / 'monitor', H): sys.path.insert(0, str(p))
import run_e2e  # noqa: E402
from cryptoclaim import cbom, config_baseline, engine  # noqa: E402
from freeze import manifest, digest  # noqa: E402

VERDICTS = {'SUPPORTED', 'UNDECLARED', 'CONTRADICTED', 'CONFLICTING', 'UNVERIFIED', 'EXPLAINED', 'UNATTRIBUTED', 'NOT_CLAIMED'}
ATTR = {'verified', 'mismatch', 'unverified', 'conflicting'}
CONFIDENT = {'SUPPORTED', 'UNDECLARED', 'CONTRADICTED', 'CONFLICTING', 'EXPLAINED'}   # verdicts that assert something
ABSTAIN = {'UNVERIFIED', 'UNATTRIBUTED', 'NOT_CLAIMED'}                              # verdicts that withhold a conclusion


def check_freeze(scenarios, frozen):
    f = json.loads(pathlib.Path(frozen).read_text())
    now = manifest(scenarios)
    if digest(now) != f['sha256']:
        diffs = [k for k in now if now[k] != f['manifest'].get(k)]
        detail = {k: sorted(set(map(str, now[k].items() if isinstance(now[k], dict) else [now[k]])) ^ set(map(str, f['manifest'][k].items() if isinstance(f['manifest'].get(k), dict) else [f['manifest'].get(k)])))[:4] for k in diffs}
        raise SystemExit(f'freeze manifest mismatch in {diffs}; refusing to run.\n{json.dumps(detail, indent=1)[:2000]}')
    return f['sha256']


def validate_labels(s, name):
    for a, v in s.get('labels', {}).items():
        if v not in VERDICTS: raise ValueError(f'{name}: label {a}={v} is not a verdict ({sorted(VERDICTS)})')
    for k, v in s.get('attribute_labels', {}).items():
        if '|' not in k or v not in ATTR: raise ValueError(f'{name}: attribute label {k}={v} must be "asset|attr": one of {sorted(ATTR)}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--scenarios', default=str(H / 'scenarios')); ap.add_argument('--frozen', default=str(H / 'FROZEN.json'))
    ap.add_argument('--out', default=str(ROOT / 'results/heldout'))
    a = ap.parse_args()
    fsha = check_freeze(a.scenarios, a.frozen)
    out = pathlib.Path(a.out); out.mkdir(parents=True, exist_ok=True); run_e2e.OUT = out
    work = pathlib.Path(tempfile.mkdtemp(prefix='cc-heldout-'))
    sp.run(['gcc', '-O2', '-shared', '-fPIC', str(ROOT / 'monitor/cv_monitor.c'), '-o', str(work / 'cv_monitor.so'), '-ldl', '-lcrypto', '-lpthread'], check=True)
    certs = work / 'certs'; certs.mkdir(); run_e2e.make_certs(certs)
    rows, arows, per_scen, failed, invalid = [], [], [], [], []
    sdirs = sorted(p for p in pathlib.Path(a.scenarios).iterdir() if p.is_dir() and (p / 'scenario.json').exists())
    for sdir in sdirs:
        # 0. Scenario file: a malformed scenario is recorded as a failed scenario, never a crash of the benchmark.
        s = None
        try:
            s = json.loads((sdir / 'scenario.json').read_text())
            if not isinstance(s, dict): raise ValueError('scenario.json is not a JSON object')
            validate_labels(s, sdir.name)
            if 'mosquitto_conf' not in s: raise ValueError('missing required field mosquitto_conf')
            if not (sdir / 'cbom.json').exists() and 'cbom_assets' not in s: raise ValueError('neither cbom.json nor cbom_assets given')
        except Exception as e:                       # malformed JSON, wrong types, bad labels: this scenario fails, the run continues
            known = isinstance(s, dict)
            lab = s.get('labels', {}) if known else {}
            alab = s.get('attribute_labels', {}) if known else {}
            rec = {'scenario': sdir.name, 'labelled_assets': len(lab) if isinstance(lab, dict) else 0,
                   'attribute_labels': len(alab) if isinstance(alab, dict) else 0, 'expect_cbom_invalid': False,
                   'labels_known': known, 'stage': 'scenario', 'error': f'{type(e).__name__}: {e}'[:300]}
            failed.append(rec); per_scen.append({**rec, 'status': 'scenario_invalid'}); continue
        n_lab, n_alab = len(s.get('labels', {})), len(s.get('attribute_labels', {}))
        expect_invalid = bool(s.get('expect_cbom_invalid', False))
        base = {'scenario': sdir.name, 'labelled_assets': n_lab, 'attribute_labels': n_alab, 'expect_cbom_invalid': expect_invalid, 'labels_known': True}
        # 1. CBOM document check first: an invalid document is a separate outcome, never a reconciliation result.
        schema, p, perr = None, None, None
        try:
            if (sdir / 'cbom.json').exists():
                doc = json.loads((sdir / 'cbom.json').read_text())          # malformed JSON -> invalid document
            else:
                doc = cbom.build(s['cbom_assets'], s.get('cbom_scope'), attrs=s.get('cbom_attributes'))  # no default scope
            schema = cbom.validate(doc)
            if schema is None:                                                 # the parser runs only on schema-valid documents
                p = cbom.parse(doc)
        except Exception as e:                                                 # malformed JSON, builder or parser rejection
            perr = f'{type(e).__name__}: {e}'[:300]
        if schema is not None or perr is not None:
            rec = {**base, 'schema_error': (schema or '')[:300] or None, 'parse_error': perr,
                   'outcome': 'invalid_rejected_as_expected' if expect_invalid else 'invalid_unexpected'}
            invalid.append(rec); per_scen.append({**rec, 'status': 'cbom_invalid'}); continue
        if expect_invalid:   # author expected rejection but the document validated: a tool error, kept out of reconciliation
            rec = {**base, 'schema_error': None, 'parse_error': None, 'outcome': 'invalid_expected_but_accepted'}
            invalid.append(rec); per_scen.append({**rec, 'status': 'invalid_expected_but_accepted'}); continue
        # 2. Same pipeline as development.
        spec = {'conf': s['mosquitto_conf'], **({'openssl_conf': s['openssl_conf']} if s.get('openssl_conf') else {}), **({'password': s['password']} if s.get('password') else {})}
        name = 'H_' + sdir.name
        try:
            r = run_e2e.run_scenario(name, spec, work, certs)
        except Exception as e:                                                 # counted, never silently skipped
            rec = {**base, 'stage': 'run', 'error': f'{type(e).__name__}: {e}'[:300]}
            failed.append(rec); per_scen.append({**rec, 'status': 'run_failed'}); continue
        # 3. Reconciliation: an exception fails this scenario only.
        try:
            inv = r['inventory']
            dep = {x['asset']: x['outcome'] for x in r['deployment_records']}
            for x in r['password_file_assets']: dep[x] = 'enabled'
            pw_attrs = config_baseline.password_assets(str(out / name / 'passwd') if s.get('password') else None)[1]
            tls_mods = tuple(sorted({pathlib.Path(l['path']).name for l in inv['libraries'] if 'libssl' in l['path']}))
            beh = engine.behaviour_assets(r['behaviour_summary'], 'mosquitto', tls_mods)
            rep = engine.reconcile(p['assets'], inv, dep, beh, p['scope'], p['attrs'], pw_attrs, p['ambiguous'], p['unsupported'])
        except Exception as e:
            rec = {**base, 'stage': 'reconcile', 'error': f'{type(e).__name__}: {e}'[:300]}
            failed.append(rec); per_scen.append({**rec, 'status': 'reconcile_failed'}); continue
        v = {x['asset']: x for x in rep['assets']}
        for asset, want in s.get('labels', {}).items():
            got = v.get(asset, {}).get('verdict', 'NOT_IN_REPORT')
            rows.append({'scenario': sdir.name, 'asset': asset, 'label': want, 'tool': got, 'agree': got == want,
                         'evidence': {k: v.get(asset, {}).get(k) for k in ('P_app', 'P_lib', 'E', 'X', 'purposes', 'region', 'reasons')}})
        for key, want in s.get('attribute_labels', {}).items():
            asset, attr = key.split('|', 1)
            got = v.get(asset, {}).get('attributes', {}).get(attr, {}).get('status', 'NOT_IN_REPORT')
            arows.append({'scenario': sdir.name, 'asset': asset, 'attribute': attr, 'label': want, 'tool': got, 'agree': got == want})
        labelled = set(s.get('labels', {}))
        unexpected = [{'asset': x['asset'], 'verdict': x['verdict'], 'reasons': x['reasons']} for x in rep['assets']
                      if x['asset'] not in labelled and x['verdict'] in ('UNDECLARED', 'CONTRADICTED', 'CONFLICTING', 'UNATTRIBUTED')]
        per_scen.append({**base, 'status': 'completed', 'declared_claims': sum(1 for x in rep['assets'] if x['declared']),
                         'labelled_declared': sum(1 for x in rep['assets'] if x['declared'] and x['asset'] in labelled),
                         'tool_counts': rep['counts'],
                         'unsupported_constructs': len(p['unsupported']), 'ambiguous_claims': len(p['ambiguous']),
                         'unexpected_findings_outside_labels': unexpected, 'monitor_status': r['behaviour_summary']['status'],
                         'behaviour_excluded': r.get('behaviour_excluded'), 'parser_profile': (r.get('probe_meta') or {}).get('parser_profile')})
        (out / name / 'heldout_report.json').write_text(json.dumps({'cbom_schema_error': schema, 'parse_problems': p['problems'], 'probe_meta': r.get('probe_meta'),
                                                                    'monitor_status': r['behaviour_summary']['status'], 'report': rep}, indent=1, default=sorted))
    # --- metrics: failed scenarios never leave the denominators ---------------------------------------------------
    scored = rows
    conf = collections.Counter((x['label'], x['tool']) for x in scored)
    wrong_confident = [x for x in scored if not x['agree'] and x['tool'] in CONFIDENT]
    abstentions = [x for x in scored if not x['agree'] and x['tool'] in ABSTAIN]
    per_class = {}
    for vv in sorted(VERDICTS):
        lab = [x for x in scored if x['label'] == vv]; tool = [x for x in scored if x['tool'] == vv]
        if lab or tool: per_class[vv] = {'labelled': len(lab), 'tool': len(tool), 'agree': sum(1 for x in lab if x['agree'])}
    intended_valid = [x for x in per_scen if not x['expect_cbom_invalid']]          # scenarios meant to be reconciled
    labels_intended = sum(x['labelled_assets'] for x in intended_valid)
    alabels_intended = sum(x['attribute_labels'] for x in intended_valid)
    v_agree, a_agree = sum(1 for x in rows if x['agree']), sum(1 for x in arows if x['agree'])
    frac = lambda n, d: None if d == 0 else round(n / d, 4)
    n_completed = sum(1 for x in per_scen if x['status'] == 'completed')
    correct_reject = sum(1 for x in invalid if x['outcome'] == 'invalid_rejected_as_expected')
    res = {'frozen_sha256': fsha,
           'scenarios_total': len(sdirs),
           'scenario_status': dict(collections.Counter(x['status'] for x in per_scen)),
           # A. evaluation completion (how much of the benchmark produced a scorable result)
           'evaluation_completion': {
               'scenarios_completed_or_correctly_rejected': n_completed + correct_reject,
               'scenarios_with_unknown_label_count': sum(1 for x in per_scen if not x.get('labels_known', True)),
               'scenarios_total': len(sdirs),
               'verdict_labels_scored': len(rows), 'verdict_labels_in_benchmark': labels_intended,
               'attribute_labels_scored': len(arows), 'attribute_labels_in_benchmark': alabels_intended,
               'verdict_label_completion': frac(len(rows), labels_intended),
               'attribute_label_completion': frac(len(arows), alabels_intended)},
           # B. agreement on valid documents that were reconciled (completed scenarios only)
           'completed_scenario_agreement': {
               'verdict_agree': v_agree, 'verdict_scored': len(rows), 'verdict_rate': frac(v_agree, len(rows)),
               'attribute_agree': a_agree, 'attribute_scored': len(arows), 'attribute_rate': frac(a_agree, len(arows)),
               'wrong_confident_verdicts': len(wrong_confident), 'abstentions_on_labelled': len(abstentions)},
           # C. end-to-end: every label of every scenario meant to be reconciled; an unscored label counts as not agreed
           'end_to_end_agreement': {'verdict': f'{v_agree}/{labels_intended}', 'verdict_rate': frac(v_agree, labels_intended),
                                    'attribute': f'{a_agree}/{alabels_intended}', 'attribute_rate': frac(a_agree, alabels_intended)},
           # D. invalid CBOM documents: reported separately, never mixed into reconciliation agreement
           'invalid_cbom_documents': {'total': sum(1 for x in invalid if x['outcome'] != 'invalid_expected_but_accepted'),
                                      'rejected_as_expected': correct_reject,
                                      'unexpected_invalid': sum(1 for x in invalid if x['outcome'] == 'invalid_unexpected'),
                                      'expected_invalid_but_accepted': sum(1 for x in invalid if x['outcome'] == 'invalid_expected_but_accepted'),
                                      'records': invalid},
           'scenarios_failed': failed,
           'per_class': per_class, 'confusion': {f'{k[0]} -> {k[1]}': n for k, n in sorted(conf.items())},
           'coverage_per_scenario': per_scen,
           'disagreements': [x for x in rows + arows if x['agree'] is False], 'rows': rows, 'attribute_rows': arows,
           'adjudication': 'Fill heldout/ADJUDICATION.md per PROTOCOL.md: tool-wrong / label-wrong / ambiguous, with the deciding raw evidence line; also review every unexpected finding outside the labelled set, every failed scenario and every invalid document.'}
    (out / 'heldout_results.json').write_text(json.dumps(res, indent=1))
    ec, ca, ee, ic = res['evaluation_completion'], res['completed_scenario_agreement'], res['end_to_end_agreement'], res['invalid_cbom_documents']
    print(f"scenarios {len(sdirs)} {res['scenario_status']}\n"
          f"completion: {ec['scenarios_completed_or_correctly_rejected']}/{len(sdirs)} scenarios; verdict labels scored {ec['verdict_labels_scored']}/{ec['verdict_labels_in_benchmark']}\n"
          f"completed-scenario agreement: verdicts {ca['verdict_agree']}/{ca['verdict_scored']} (wrong confident {ca['wrong_confident_verdicts']}, abstentions {ca['abstentions_on_labelled']}); "
          f"attributes {ca['attribute_agree']}/{ca['attribute_scored']}\n"
          f"end-to-end agreement: verdicts {ee['verdict']}; attributes {ee['attribute']}\n"
          f"invalid CBOMs: {ic['total']} (rejected as expected {ic['rejected_as_expected']}, unexpected {ic['unexpected_invalid']}, expected-invalid accepted {ic['expected_invalid_but_accepted']})\n"
          f"unexpected findings outside labels {sum(len(x.get('unexpected_findings_outside_labels', [])) for x in per_scen)} -> {out / 'heldout_results.json'}")


if __name__ == '__main__':
    main()
