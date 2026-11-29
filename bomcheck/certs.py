"""Certificate checks (image files and, optionally, a live TLS endpoint) and CBOM certificate claims."""
import datetime as dt, pathlib, re, subprocess as sp
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from . import cdx
from .findings import F

WEAK_SIG = {'sha1', 'md5', 'md2'}


def load_certs(path):
    data = pathlib.Path(path).read_bytes()
    if b'BEGIN CERTIFICATE' in data:
        return [x509.load_pem_x509_certificate(m.group(0)) for m in re.finditer(rb'-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----', data, re.S)]
    try:
        return [x509.load_der_x509_certificate(data)]
    except ValueError:
        return []


def live_chain(hostport, cafile=None):
    r = sp.run(['openssl', 's_client', '-connect', hostport, '-showcerts'] + (['-CAfile', cafile] if cafile else []),
               input='', capture_output=True, text=True, timeout=10)
    return [x509.load_pem_x509_certificate(m.group(0).encode()) for m in re.finditer(r'-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----', r.stdout, re.S)]


def describe(c):
    k = c.public_key()
    kd = f'RSA-{k.key_size}' if isinstance(k, rsa.RSAPublicKey) else f'EC-{k.curve.name}' if isinstance(k, ec.EllipticCurvePublicKey) else type(k).__name__
    h = c.signature_hash_algorithm.name if c.signature_hash_algorithm else 'none'
    return {'subject': c.subject.rfc4514_string(), 'issuer': c.issuer.rfc4514_string(), 'not_before': c.not_valid_before_utc.isoformat(),
            'not_after': c.not_valid_after_utc.isoformat(), 'key': kd, 'sig_hash': h, 'serial': format(c.serial_number, 'x'),
            'sha256': c.fingerprint(hashes.SHA256()).hex()}


def self_signed(c):
    if c.issuer != c.subject: return False
    k = c.public_key()
    try:
        if isinstance(k, rsa.RSAPublicKey): k.verify(c.signature, c.tbs_certificate_bytes, padding.PKCS1v15(), c.signature_hash_algorithm)
        elif isinstance(k, ec.EllipticCurvePublicKey): k.verify(c.signature, c.tbs_certificate_bytes, ec.ECDSA(c.signature_hash_algorithm))
        else: return True
        return True
    except Exception:
        return False


def check(c, where, now=None, is_ca_file=False):
    now = now or dt.datetime.now(dt.timezone.utc); d = describe(c); out = []
    if now > c.not_valid_after_utc:
        out.append(F('CERT_EXPIRED', where, 'CONFIRMED', 'high', None, f"notAfter {d['not_after'][:10]}", [where], d['subject']))
    if now < c.not_valid_before_utc:
        out.append(F('CERT_NOT_YET_VALID', where, 'CONFIRMED', 'medium', None, f"notBefore {d['not_before'][:10]}", [where], d['subject']))
    try:
        ca = c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        ca = False
    if self_signed(c) and not (ca and is_ca_file):
        out.append(F('CERT_SELF_SIGNED', where, 'CONFIRMED', 'medium', None, d['subject'], [where],
                     'self-signed end-entity certificate: no third-party trust anchor'))
    k = c.public_key()
    if (isinstance(k, rsa.RSAPublicKey) and k.key_size < 2048) or (isinstance(k, ec.EllipticCurvePublicKey) and k.curve.key_size < 224):
        out.append(F('WEAK_KEY', where, 'CONFIRMED', 'high', None, d['key'], [where], 'below NIST SP 800-131A minimum (RSA 2048, EC 224)'))
    if d['sig_hash'] in WEAK_SIG:
        out.append(F('DEPRECATED_PRIMITIVE', where, 'CONFIRMED', 'high', None, f"{d['sig_hash']} signature", [where], 'certificate signed with a deprecated hash'))
    return d, out


def cbom_cert_claims(doc):
    """CycloneDX cryptographic-asset components with assetType=certificate."""
    out = []
    for c in cdx.components(doc):
        cp = (c.get('cryptoProperties') or {})
        if cp.get('assetType') == 'certificate':
            out.append({'name': c.get('name'), 'props': cp.get('certificateProperties') or {}, 'sha256': cdx.sha256(c),
                        'path': next((p['value'] for p in c.get('properties') or [] if p.get('name') == 'bomcheck:path'), None)})
    return out


def verify(ev, root, cbom_doc=None, endpoint=None, cafile=None, now=None):
    out, seen = [], []
    root = pathlib.Path(root)
    for item in ev['certs']:
        rel = item['path']
        is_ca = bool(re.search(r'(^|/)(ca|ca-certificates?|.*-ca|root)[^/]*\.(crt|pem)$', rel, re.I))
        for c in load_certs(root / rel):
            d, fs = check(c, rel, now, is_ca); d['path'] = rel; seen.append(d); out += fs
    if endpoint:
        for i, c in enumerate(live_chain(endpoint, cafile)):
            where = f'{endpoint} (chain[{i}])'; d, fs = check(c, where, now, i > 0); d['path'] = where; seen.append(d); out += fs
    for k in ev['keys']:
        out.append(F('PRIVATE_KEY_IN_IMAGE', k['path'], 'INFO' if k['encrypted'] else 'CONFIRMED', 'medium' if not k['encrypted'] else 'info',
                     None, 'encrypted' if k['encrypted'] else 'unencrypted private key', [k['path']],
                     'device-unique keys belong in protected storage; a key shipped in every image is shared by all devices'))
    if cbom_doc is not None:
        claims = cbom_cert_claims(cbom_doc); used = set()
        for cl in claims:
            tgt = [d for d in seen if (cl['sha256'] and d['sha256'] == cl['sha256']) or (cl['path'] and d['path'] == cl['path'])
                   or (cl['props'].get('subjectName') and cl['props']['subjectName'] in d['subject'])]
            if not tgt:
                out.append(F('CBOM_UNVERIFIED', cl['name'], 'UNVERIFIED', 'low', 'certificate', None, [], 'declared certificate not found in image or endpoint'))
                continue
            for d in tgt:
                used.add(d['sha256'])
                na = cl['props'].get('notValidAfter')
                if na and na[:10] != d['not_after'][:10]:
                    out.append(F('CERT_CLAIM_MISMATCH', cl['name'], 'CONFIRMED', 'medium', f'notValidAfter {na[:10]}', f"notAfter {d['not_after'][:10]}", [d['path']]))
                sa = (cl['props'].get('signatureAlgorithmRef') or cl['props'].get('signatureAlgorithm') or '').lower()
                if sa and d['sig_hash'] not in sa.replace('-', ''):
                    out.append(F('CERT_CLAIM_MISMATCH', cl['name'], 'CONFIRMED', 'medium', f'signature {sa}', f"{d['sig_hash']} signature", [d['path']]))
        for d in seen:
            if d['sha256'] not in used and not d['path'].startswith(('etc/ssl/certs', 'usr/share/ca-certificates')):
                out.append(F('CERT_UNDECLARED', d['path'], 'CONFIRMED', 'medium', None, d['subject'], [d['path']], 'certificate present but not declared in the CBOM'))
    return out, seen
