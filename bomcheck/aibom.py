"""AI-BOM verification: declared machine-learning models and runtimes vs. models/runtimes found in the image."""
import json, pathlib
from . import cdx
from .findings import F
REQ = json.loads((pathlib.Path(__file__).parent / 'rules/aibom_required.json').read_text())


def _get(d, path):
    for k in path.split('.'):
        if not isinstance(d, dict) or k not in d or d[k] in (None, '', [], {}): return None
        d = d[k]
    return d


def verify(doc, ev):
    out = []
    comps = cdx.components(doc)
    models = [c for c in comps if c.get('type') == 'machine-learning-model']
    libs = {cdx.norm(c.get('name')): c for c in comps if c.get('type') in ('library', 'framework', 'application')}
    by_ref = {c.get('bom-ref') or c.get('name'): c for c in comps}
    dmap = cdx.deps(doc)
    found = {m['sha256']: m for m in ev['models']}
    used = set()
    for m in models:
        ref = m.get('bom-ref') or m.get('name'); h = cdx.sha256(m)
        path = next((p['value'] for p in m.get('properties') or [] if p.get('name') == 'bomcheck:path'), None)
        hit = found.get(h) if h else None
        byname = [x for x in ev['models'] if path and x['path'] == path] or [x for x in ev['models'] if pathlib.Path(x['path']).stem == m.get('name')]
        if hit is None and byname:
            x = byname[0]; used.add(x['sha256'])
            if h: out.append(F('MODEL_HASH_MISMATCH', m.get('name'), 'CONFIRMED', 'high', h[:16] + '…', x['sha256'][:16] + '…', [x['path']],
                                'model file differs from the declared artifact'))
            hit = x
        elif hit is None:
            out.append(F('MODEL_NOT_FOUND', m.get('name'), 'UNVERIFIED', 'medium', h[:16] + '…' if h else None, None, [],
                         'declared model not found in the extracted image'))
        else:
            used.add(h)
        missing = [p for p in REQ['required'] if _get(m, p) is None]
        if missing:
            out.append(F('MISSING_MODEL_METADATA', m.get('name'), 'CONFIRMED', 'medium', None, ', '.join(missing), [], f'{len(missing)} required field(s) absent'))
        if hit:   # runtime consistency
            need = REQ['format_runtime'].get(hit['format'], [])
            decl_rt = [cdx.norm(by_ref[r].get('name')) for r in dmap.get(ref, set()) if r in by_ref]
            present = {cdx.norm(k): v for k, v in ev['runtimes'].items()}
            if decl_rt and not any(cdx.norm(n) in decl_rt for n in need):
                out.append(F('INCONSISTENT_RUNTIME', m.get('name'), 'CONFIRMED', 'high', ', '.join(decl_rt), f"{hit['format']} model needs {' or '.join(need)}",
                             [hit['path']], 'declared runtime cannot execute this model format'))
            if not any(cdx.norm(n) in present for n in need):
                out.append(F('INCONSISTENT_RUNTIME', m.get('name'), 'CONFIRMED', 'high', None, f"no {' or '.join(need)} runtime in image", [hit['path']],
                             'model format has no matching runtime on the device'))
            for n in need:
                rt, dl = present.get(cdx.norm(n)), libs.get(cdx.norm(n))
                if rt and dl and dl.get('version') and rt.get('version') and dl['version'] != rt['version']:
                    out.append(F('INCONSISTENT_RUNTIME', n, 'CONFIRMED', 'medium', dl['version'], rt['version'], [rt['path']], 'declared runtime version differs from the device'))
            if not decl_rt:
                out.append(F('INCONSISTENT_RUNTIME', m.get('name'), 'CONFIRMED', 'low', None, f"runs on {', '.join(n for n in need if cdx.norm(n) in present) or '?'}", [],
                             'AI-BOM declares no runtime dependency for the model'))
        prov = [p for p in ('modelCard.modelParameters.datasets', 'supplier', 'pedigree') if _get(m, p)]
        if prov:
            out.append(F('UNVERIFIABLE_PROVENANCE', m.get('name'), 'UNVERIFIED', 'info', ', '.join(prov), None, [],
                         'training-data and supplier claims cannot be checked from device evidence'))
    for x in ev['models']:
        if x['sha256'] not in used:
            meta = x.get('onnx') or {}
            out.append(F('UNDECLARED_MODEL', x['path'], 'CONFIRMED', 'high', None, f"{x['format']} model, {x['size']} bytes"
                         + (f", producer {meta.get('producer')}" if meta.get('producer') else ''), [x['path']], 'AI model on the device is not in the AI-BOM'))
    return out
