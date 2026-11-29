"""Version-range advisory matching with distributor-backport evidence."""
import json, pathlib, re
ADV = json.loads((pathlib.Path(__file__).parent / 'rules/advisories.json').read_text())


def upstream(v):
    """'1:3.0.13-0ubuntu3.16' -> '3.0.13'; '2.0.20' -> '2.0.20'."""
    if not v: return None
    v = v.split(':', 1)[-1]; v = re.split(r'[-+~]', v)[0]
    return v


def vkey(v):
    return tuple(int(x) if x.isdigit() else x for x in re.findall(r'\d+|[a-z]+', v or ''))


def match(name, version, source=None, changelog_cves=None):
    """-> list of (status, advisory). status: 'vulnerable' | 'patched_by_distributor'."""
    up = upstream(version); out = []
    if not up: return out
    for a in ADV['advisories']:
        if name not in a['component'] and (source or '') not in a['component']: continue
        if vkey(a['introduced']) <= vkey(up) < vkey(a['fixed']):
            backported = changelog_cves is not None and a['id'] in changelog_cves
            out.append(('patched_by_distributor' if backported else 'vulnerable', a))
    return out
