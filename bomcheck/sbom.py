"""SBOM verification: declared CycloneDX components vs. components evidenced in the device image."""
from . import cdx, vuln
from .findings import F


def _match(decl, comps):
    names = {cdx.norm(decl.get('name'))}
    purl = decl.get('purl') or ''
    if purl: names.add(cdx.norm(purl.split('/')[-1].split('@')[0]))
    return [c for c in comps.values() if cdx.norm(c['name']) in names or cdx.norm(c.get('source')) in names]


def verify(doc, ev):
    out, comps = [], ev['components']
    declared = [c for c in cdx.components(doc) if c.get('type') in (None, 'library', 'application', 'framework', 'operating-system', 'firmware', 'container')]
    matched, ref_of = set(), {}
    for d in declared:
        ms = _match(d, comps); ref = d.get('bom-ref') or d.get('name')
        if not ms:
            out.append(F('NOT_FOUND_IN_IMAGE', d.get('name'), 'UNVERIFIED', 'low', declared=d.get('version'),
                         detail='declared component has no evidence in the extracted image (not treated as proof of absence)'))
            continue
        for m in ms:
            matched.add(m['name']); ref_of[m['name']] = ref
            ev_ = m.get('evidence', [])[:2]
            if d.get('version'):
                if m.get('version') is None:
                    out.append(F('VERSION_UNVERIFIABLE', m['name'], 'UNVERIFIED', 'low', d['version'], None, ev_,
                                 'no version evidence (e.g. library without package metadata or version string)'))
                elif vuln.upstream(m['version']) != vuln.upstream(d['version']) and m['version'] != d['version']:
                    out.append(F('INCORRECT_VERSION', m['name'], 'CONFIRMED', 'medium', d['version'], m['version'],
                                 ev_ + ([m['version_source']] if m.get('version_source') else [])))
            lic = cdx.licenses(d)
            if not lic:
                out.append(F('LICENSE_MISSING', m['name'], 'CONFIRMED', 'low', None, m.get('license'),
                             [m['license_source']] if m.get('license_source') else []))
            elif m.get('license') and not (cdx.spdx_set(' OR '.join(lic)) & cdx.spdx_set(m['license'])):
                out.append(F('LICENSE_MISMATCH', m['name'], 'CONFIRMED', 'medium', ' OR '.join(lic), m['license'], [m.get('license_source')]))
            h = cdx.sha256(d)
            if h and m.get('files'):
                if all(f['sha256'] != h for f in m['files']):
                    out.append(F('PROVENANCE_HASH_MISMATCH', m['name'], 'CONFIRMED', 'high', h[:16] + '…',
                                 ', '.join(f['sha256'][:16] + '…' for f in m['files'][:2]), [f['path'] for f in m['files'][:2]]))
    for name, c in comps.items():
        if name not in matched:
            out.append(F('MISSING_COMPONENT', name, 'CONFIRMED', 'medium', None, c.get('version'), c.get('evidence', [])[:2]
                         + [f['path'] for f in c.get('files', [])[:1]]))
    hashes = {cdx.sha256(d) for d in declared if cdx.sha256(d)}
    names = {cdx.norm(d.get('name')) for d in declared}
    for u in ev.get('unowned_elf', []):
        base = cdx.norm(u['path'].rsplit('/', 1)[-1].split('.so')[0])
        if u['sha256'] in hashes or base in names: continue
        out.append(F('UNIDENTIFIED_BINARY', u['path'], 'UNVERIFIED', 'medium', None, 'ELF with no package record, classifier match or SBOM entry'
                     + (' (stripped)' if u['stripped'] else ''), [u['path']], 'unknown or proprietary component: identity and version cannot be established'))
    dmap = cdx.deps(doc)
    for a, b in ev['edges']:
        if a in ref_of and b in ref_of and ref_of[b] not in dmap.get(ref_of[a], set()):
            out.append(F('UNDECLARED_DEPENDENCY', f'{a} -> {b}', 'CONFIRMED', 'low', None, f'{a} needs {b}',
                         [f'ELF DT_NEEDED of {a}']))
    for name, c in comps.items():
        for status, a in vuln.match(name, c.get('version'), c.get('source'), c.get('changelog_cves')):
            if status == 'vulnerable':
                out.append(F('VULNERABLE_COMPONENT', name, 'CONFIRMED', a['severity'] if a['severity'] in ('low', 'medium', 'high') else 'medium',
                             None, c['version'], [a['source']], f"{a['id']}: {a['summary']} (fixed in {a['fixed']})"))
            else:
                out.append(F('PATCHED_BY_DISTRIBUTOR', name, 'INFO', 'info', None, c['version'],
                             ['package changelog lists ' + a['id']], f"{a['id']} affects upstream {vuln.upstream(c['version'])} but the distributor backported the fix"))
    return out
