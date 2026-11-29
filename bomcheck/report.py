"""Unified verification report (JSON + Markdown)."""
import collections, datetime as dt, json
from .findings import TAXONOMY


def build(meta, findings, extra=None):
    cnt = collections.Counter((f['bom'], f['status']) for f in findings)
    bytax = collections.Counter(f['taxonomy'] for f in findings if f['status'] == 'CONFIRMED')
    return {'tool': 'bomcheck', 'generated': dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds'), **meta,
            'summary': {f'{b}:{s}': n for (b, s), n in sorted(cnt.items())}, 'confirmed_by_taxonomy': dict(sorted(bytax.items())),
            'findings': findings, **(extra or {})}


def markdown(rep):
    L = [f"# Verification report: {rep.get('device', 'device')}", '', f"Generated {rep['generated']} by bomcheck. "
         'CONFIRMED = demonstrated by device evidence; UNVERIFIED = the claim cannot be checked (never treated as absence); INFO = context.', '']
    if rep.get('extraction'):
        e = rep['extraction']; L += [f"**Image:** `{e['image']}` — {e['status']} via {' → '.join(e['steps']) or 'n/a'}" + (f"; warnings: {'; '.join(e['warnings'])}" if e['warnings'] else ''), '']
    L += ['| BOM | Confirmed | Unverified | Info |', '|---|---|---|---|']
    for b in ('SBOM', 'CBOM', 'AIBOM', 'ALL'):
        n = {s: rep['summary'].get(f'{b}:{s}', 0) for s in ('CONFIRMED', 'UNVERIFIED', 'INFO')}
        if any(n.values()): L.append(f"| {b} | {n['CONFIRMED']} | {n['UNVERIFIED']} | {n['INFO']} |")
    L += ['', '| Status | Severity | BOM | Taxonomy class | Subject | Declared | Observed |', '|---|---|---|---|---|---|---|']
    order = {'CONFIRMED': 0, 'UNVERIFIED': 1, 'INFO': 2}; sev = {'high': 0, 'medium': 1, 'low': 2, 'info': 3}
    for f in sorted(rep['findings'], key=lambda f: (order[f['status']], sev.get(f['severity'], 9), f['bom'])):
        L.append(f"| {f['status']} | {f['severity']} | {f['bom']} | {f['taxonomy']} (`{f['code']}`) | `{f['subject']}` | {f['declared'] or ''} | {f['observed'] or ''} |")
    return '\n'.join(L) + '\n'
