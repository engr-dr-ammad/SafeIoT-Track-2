"""CycloneDX 1.6 CBOM <-> CryptoClaim asset model (v0.5). Supported subset: docs/CBOM_SUBSET.md.

Parsing is conservative: nothing is silently discarded.
  unsupported  constructs outside the subset (reported as UNVERIFIED claims)
  ambiguous    claims whose identity is unclear (name/mode/OID disagree, suite under the wrong
               protocol version, unknown name) -> may never be SUPPORTED or CONTRADICTED
  problems     human-readable list of everything above
Scope (metadata property cryptoclaim:scope = product | deployment) is required; if missing,
scope-dependent verdicts become UNVERIFIED.
"""
import json
import re

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

_VALIDATOR = JsonStrictValidator(SchemaVersion.V1_6)
PROTO_VER = {'proto:tls1': '1.0', 'proto:tls1.1': '1.1', 'proto:tls1.2': '1.2', 'proto:tls1.3': '1.3'}
SUITE_IDS = {}
OIDS = {'AES-128-CBC': '2.16.840.1.101.3.4.1.2', 'AES-128-GCM': '2.16.840.1.101.3.4.1.6', 'AES-192-CBC': '2.16.840.1.101.3.4.1.22',
        'AES-192-GCM': '2.16.840.1.101.3.4.1.26', 'AES-256-CBC': '2.16.840.1.101.3.4.1.42', 'AES-256-GCM': '2.16.840.1.101.3.4.1.46',
        'SHA-256': '2.16.840.1.101.3.4.2.1', 'SHA-384': '2.16.840.1.101.3.4.2.2', 'SHA-512': '2.16.840.1.101.3.4.2.3', 'SHA-1': '1.3.14.3.2.26',
        'MD5': '1.2.840.113549.2.5', 'DES-EDE3-CBC': '1.2.840.113549.3.7', 'ChaCha20-Poly1305': '1.2.840.113549.1.9.16.3.18',
        'PBKDF2-HMAC-SHA512': '1.2.840.113549.1.5.12', 'PBKDF2-HMAC-SHA256': '1.2.840.113549.1.5.12', 'PBKDF2-HMAC-SHA1': '1.2.840.113549.1.5.12',
        'sha256WithRSAEncryption': '1.2.840.113549.1.1.11'}
KEY_OID = {'RSA': '1.2.840.113549.1.1.1', 'EC': '1.2.840.10045.2.1'}
IS13 = lambda s: s.startswith('TLS_AES_') or s.startswith('TLS_CHACHA20_')


def _mode(name):
    m = re.search(r'-(GCM|CBC|CCM|CTR|ECB|OFB|CFB)$', name)
    return m.group(1).lower() if m else ('gcm' if 'Poly1305' in name else None)


def _primitive(name):
    if name.startswith('SHA') or name == 'MD5': return 'hash'
    if 'GCM' in name or 'CCM' in name or 'Poly1305' in name: return 'ae'
    return 'block-cipher'


def _alg(ref, name, primitive, extra=None, props=None, oid=None):
    ap = {'primitive': primitive}; ap.update(extra or {})
    cp = {'assetType': 'algorithm', 'algorithmProperties': ap}
    if oid: cp['oid'] = oid
    c = {'type': 'cryptographic-asset', 'bom-ref': ref, 'name': name, 'cryptoProperties': cp}
    if props: c['properties'] = [{'name': k, 'value': str(v)} for k, v in props.items()]
    return c


def build(assets, scope, subject='mosquitto', attrs=None):
    attrs = attrs or {}; assets = sorted(set(assets)); comps = []
    suites = [a[6:] for a in assets if a.startswith('suite:')]
    protos = [a for a in assets if a.startswith('proto:')]
    placed = set()
    for p in protos:
        ver = PROTO_VER[p]
        mine = [s for s in suites if IS13(s) == (ver == '1.3') and (ver in ('1.2', '1.3') or not IS13(s))]
        if ver in ('1.0', '1.1'): mine = []   # suites listed once, under TLS 1.2 or 1.3
        placed |= set(mine)
        cs = [{'name': s, **({'identifiers': [SUITE_IDS[s]]} if s in SUITE_IDS else {})} for s in mine]
        comps.append({'type': 'cryptographic-asset', 'bom-ref': p, 'name': f'TLS {ver}',
                      'cryptoProperties': {'assetType': 'protocol', 'protocolProperties': {'type': 'tls', 'version': ver, 'cipherSuites': cs}}})
    orphan = [s for s in suites if s not in placed]
    if orphan:
        comps.append({'type': 'cryptographic-asset', 'bom-ref': 'proto:unspecified', 'name': 'TLS (version unspecified)',
                      'cryptoProperties': {'assetType': 'protocol', 'protocolProperties': {'type': 'tls', 'cipherSuites': [{'name': s} for s in orphan]}}})
    for a in assets:
        kind, _, v = a.partition(':')
        if kind == 'group': comps.append(_alg(a, v, 'key-agree', props={'cryptoclaim:role': 'tls-group'}))
        elif kind == 'sigalg': comps.append(_alg(a, v, 'signature', props={'cryptoclaim:role': 'tls-signature-scheme'}))
        elif kind == 'alg':
            extra = {'mode': _mode(v)} if _mode(v) else {}
            comps.append(_alg(a, v, _primitive(v), extra, oid=OIDS.get(v)))
        elif kind == 'kdf': comps.append(_alg(a, v, 'kdf', props={f'cryptoclaim:{k}': x for k, x in attrs.get(a, {}).items()}, oid=OIDS.get(v)))
        elif kind == 'pwhash': comps.append(_alg(a, v, 'hash', props={'cryptoclaim:role': 'password-hash'}))
        elif kind == 'certkey':
            alg, _, bits = v.partition('-')
            comps.append({'type': 'cryptographic-asset', 'bom-ref': a, 'name': f'server certificate key {v}',
                          'cryptoProperties': {'assetType': 'related-crypto-material', 'oid': KEY_OID.get(alg, '0'),
                                               'relatedCryptoMaterialProperties': {'type': 'public-key', 'size': int(bits) if bits.isdigit() else 0}}})
        elif kind == 'certsig': comps.append(_alg(a, v, 'signature', props={'cryptoclaim:role': 'certificate-signature'}, oid=OIDS.get(v)))
    meta = {'component': {'type': 'application', 'name': subject, 'bom-ref': 'subject'}}
    if scope: meta['properties'] = [{'name': 'cryptoclaim:scope', 'value': scope}]
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1, 'metadata': meta, 'components': comps}


def validate(doc):
    err = _VALIDATOR.validate_str(json.dumps(doc))
    return None if err is None else str(err)


def parse(doc):
    """CBOM -> dict(assets, attrs, scope, ambiguous, unsupported, problems). Raises on non-CycloneDX-1.6 input."""
    if not isinstance(doc, dict) or doc.get('bomFormat') != 'CycloneDX' or doc.get('specVersion') != '1.6':
        raise ValueError('expected a CycloneDX 1.6 JSON document')
    problems, ambiguous, unsupported = [], set(), []
    props = {p.get('name'): p.get('value') for p in doc.get('metadata', {}).get('properties', [])}
    scope = props.get('cryptoclaim:scope')
    if scope not in ('product', 'deployment'):
        problems.append('scope missing or unknown'); scope = None
    assets, attrs, seen_refs = set(), {}, set()
    inv_ver = {v: k for k, v in PROTO_VER.items()}
    for c in doc.get('components', []):
        ref = c.get('bom-ref', c.get('name', '?'))
        if ref in seen_refs: problems.append(f'duplicate bom-ref {ref}')
        seen_refs.add(ref)
        if c.get('type') != 'cryptographic-asset':
            continue   # non-crypto components are outside a CBOM's claims
        cp = c.get('cryptoProperties', {}); at = cp.get('assetType'); name = c.get('name', '')
        cprops = {p.get('name'): p.get('value') for p in c.get('properties', [])}
        if at == 'protocol':
            pp = cp.get('protocolProperties', {})
            if pp.get('type') != 'tls':
                unsupported.append(f'{ref}: protocol type {pp.get("type")!r}'); continue
            ver = pp.get('version')
            if ver in inv_ver: assets.add(inv_ver[ver])
            elif ver is not None: unsupported.append(f'{ref}: TLS version {ver!r}')
            for s in pp.get('cipherSuites', []):
                n = s.get('name')
                if not n:
                    unsupported.append(f'{ref}: cipher suite without name'); continue
                a = 'suite:' + n; assets.add(a)
                if ver in ('1.2', '1.3') and IS13(n) != (ver == '1.3'):
                    ambiguous.add(a); problems.append(f'{n} listed under TLS {ver}')
                if ver is None: problems.append(f'{n}: protocol version not stated')
                if n not in SUITE_IDS and not n.startswith('TLS_'):
                    ambiguous.add(a); problems.append(f'unrecognised suite name {n}')
            for k in pp:
                if k not in ('type', 'version', 'cipherSuites'): unsupported.append(f'{ref}: protocolProperties.{k}')
        elif at == 'algorithm':
            ap = cp.get('algorithmProperties', {}); prim = ap.get('primitive'); role = cprops.get('cryptoclaim:role')
            if role == 'tls-group': assets.add('group:' + name)
            elif role == 'tls-signature-scheme': assets.add('sigalg:' + name)
            elif role == 'certificate-signature': assets.add('certsig:' + name)
            elif role == 'password-hash': assets.add('pwhash:' + name)
            elif prim == 'kdf':
                a = 'kdf:' + name; assets.add(a)
                at_ = {k.split(':', 1)[1]: v for k, v in cprops.items() if k.startswith('cryptoclaim:') and k != 'cryptoclaim:role'}
                if at_: attrs[a] = at_
                if not re.fullmatch(r'PBKDF2-HMAC-SHA(1|256|512)', name): ambiguous.add(a); problems.append(f'unrecognised KDF name {name}')
            elif role is None:
                a = 'alg:' + name; assets.add(a)
                m, mode = _mode(name), ap.get('mode')
                if mode and m and mode != m: ambiguous.add(a); problems.append(f'{name}: name implies mode {m}, mode field says {mode}')
                if cp.get('oid') and name in OIDS and cp['oid'] != OIDS[name]: ambiguous.add(a); problems.append(f'{name}: OID {cp["oid"]} does not match')
                if name not in OIDS and not re.fullmatch(r'(AES-(128|192|256)-[A-Z]+|ChaCha20-Poly1305|SHA-\d+|SHA3-\d+|MD5|DES-EDE3-CBC)', name):
                    ambiguous.add(a); problems.append(f'unrecognised algorithm name {name}')
            else:
                unsupported.append(f'{ref}: role {role!r}')
        elif at == 'related-crypto-material':
            rp = cp.get('relatedCryptoMaterialProperties', {})
            if rp.get('type') == 'public-key':
                alg = {v: k for k, v in KEY_OID.items()}.get(cp.get('oid'))
                if alg is None or not rp.get('size'):
                    unsupported.append(f'{ref}: public key without recognised OID/size'); continue
                assets.add(f'certkey:{alg}-{rp["size"]}')
            else:
                unsupported.append(f'{ref}: related-crypto-material type {rp.get("type")!r}')
        else:
            unsupported.append(f'{ref}: assetType {at!r}')
    problems += [f'unsupported: {u}' for u in unsupported]
    return {'assets': assets, 'attrs': attrs, 'scope': scope, 'ambiguous': ambiguous, 'unsupported': unsupported, 'problems': problems}
