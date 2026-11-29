"""Minimal CycloneDX 1.6 reader shared by the SBOM, CBOM-certificate and AI-BOM checks."""
import json, re


def load(path_or_doc):
    doc = json.load(open(path_or_doc)) if isinstance(path_or_doc, str) else path_or_doc
    if doc.get('bomFormat') != 'CycloneDX': raise ValueError('not a CycloneDX document')
    return doc


def components(doc):
    out = []
    def walk(cs):
        for c in cs or []:
            out.append(c); walk(c.get('components'))
    walk(doc.get('components')); return out


def licenses(c):
    ls = []
    for l in c.get('licenses') or []:
        if 'expression' in l: ls.append(l['expression'])
        elif 'license' in l: ls.append(l['license'].get('id') or l['license'].get('name'))
    return [x for x in ls if x]


def sha256(c):
    return next((h['content'].lower() for h in c.get('hashes') or [] if h.get('alg', '').upper() in ('SHA-256', 'SHA256')), None)


def deps(doc):
    return {d['ref']: set(d.get('dependsOn') or []) for d in doc.get('dependencies') or []}


def norm(name):
    return re.sub(r'[^a-z0-9]+', '-', (name or '').lower()).strip('-')


def spdx_set(expr):
    return frozenset(t for t in re.split(r'\s+(?:OR|AND|WITH)\s+|[()]', expr or '') if t.strip())
