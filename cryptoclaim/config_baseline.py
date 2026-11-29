"""Configuration-derived CBOM baselines for a Mosquitto listener (static, no execution).

literal  : declares exactly what the configuration file states (how CBOMs are commonly
           hand-written). tls_version X -> TLS X only; ciphers -> those suites only.
doc_aware: applies documented semantics - Mosquitto's tls_version is a *minimum*
           (mosquitto.conf(5); src/net.c), `ciphers` covers TLS<=1.2 only, TLS 1.3 suites
           default to OpenSSL's documented list, groups/signature schemes default to
           OpenSSL 3.0's documented defaults, cipher strings are expanded with the local
           OpenSSL. It cannot see the OpenSSL system configuration or security level.
Both read password_file entries if present (declared KDF/hash type and iterations).
"""
import re
import subprocess as sp

TLS13_DEFAULT = ['TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256', 'TLS_AES_128_GCM_SHA256']
GROUPS_DEFAULT = ['x25519', 'secp256r1', 'x448', 'secp521r1', 'secp384r1', 'ffdhe2048', 'ffdhe3072', 'ffdhe4096', 'ffdhe6144', 'ffdhe8192']
SIGALGS_DEFAULT_RSA = ['rsa_pss_rsae_sha256', 'rsa_pss_rsae_sha384', 'rsa_pss_rsae_sha512', 'rsa_pkcs1_sha256', 'rsa_pkcs1_sha384', 'rsa_pkcs1_sha512']
# Classic OpenSSL names for suites that may be absent from a given build (IANA names, RFC 5246/4346)
CLASSIC = {'DES-CBC3-SHA': 'TLS_RSA_WITH_3DES_EDE_CBC_SHA', 'RC4-SHA': 'TLS_RSA_WITH_RC4_128_SHA', 'RC4-MD5': 'TLS_RSA_WITH_RC4_128_MD5',
           'ECDHE-RSA-DES-CBC3-SHA': 'TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA', 'DES-CBC-SHA': 'TLS_RSA_WITH_DES_CBC_SHA'}
VER = {'tlsv1.1': 'proto:tls1.1', 'tlsv1.2': 'proto:tls1.2', 'tlsv1.3': 'proto:tls1.3'}
ORDER = ['proto:tls1.1', 'proto:tls1.2', 'proto:tls1.3']


def parse_conf(text):
    kv = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith('#'):
            k, _, v = line.partition(' ')
            kv[k] = v.strip()
    return kv


def expand(cipher_string, literal=False):
    """literal=True lists every suite the string names (no security-level filtering)."""
    r = sp.run(['openssl', 'ciphers', '-stdname', '-tls1_2', cipher_string + (':@SECLEVEL=0' if literal else '')], capture_output=True, text=True)
    out = []
    for line in r.stdout.splitlines():
        m = re.match(r'(\S+)\s+-\s+(\S+)\s+(\S+)', line)
        if m and m.group(3) != 'TLSv1.3':
            out.append(m.group(1))
    return out


def password_assets(path):
    assets, attrs = set(), {}
    if not path:
        return assets, attrs
    for line in open(path):
        m = re.match(r'[^:]+:\$(\d)\$(?:(\d+)\$)?', line.strip())
        if not m:
            continue
        if m.group(1) == '6':
            assets.add('pwhash:SHA-512-salted')
        elif m.group(1) == '7':
            a = 'kdf:PBKDF2-HMAC-SHA512'; assets.add(a)
            it = int(m.group(2)); prev = attrs.get(a, {}).get('iterations')
            attrs[a] = {'iterations': str(min(it, int(prev)) if prev else it)}
    return assets, attrs


def cert_assets(certfile):
    t = sp.run(['openssl', 'x509', '-in', certfile, '-noout', '-text'], capture_output=True, text=True).stdout
    out = set()
    k = re.search(r'Public Key Algorithm: (\S+)', t); b = re.search(r'Public-Key: \((\d+) bit\)', t)
    if k and b:
        out.add(f"certkey:{'RSA' if 'rsa' in k.group(1).lower() else 'EC'}-{b.group(1)}")
    s = re.search(r'Signature Algorithm: (\S+)', t)
    if s:
        out.add('certsig:' + s.group(1))
    return out


def derive(conf_text, mode):
    kv = parse_conf(conf_text)
    assets = set()
    if 'certfile' in kv:
        assets |= cert_assets(kv['certfile'])
    pw, attrs = password_assets(kv.get('password_file'))
    assets |= pw
    v = kv.get('tls_version')
    if mode == 'literal':
        assets.add(VER.get(v, 'proto:tls1.2') if v else 'proto:tls1.2')  # unset: assumed "TLS 1.2"
        if 'ciphers' in kv:
            assets |= {'suite:' + s for s in expand(kv['ciphers'], literal=True)}
            for tok in kv['ciphers'].split(':'):   # names this OpenSSL build does not know at all
                if tok and not tok.startswith(('!', '-', '+', '@')) and not expand(tok, literal=True):
                    assets.add('suite:' + CLASSIC.get(tok, 'UNRESOLVED_' + tok))
        if 'ciphers_tls1.3' in kv:
            assets |= {'suite:' + s for s in kv['ciphers_tls1.3'].split(':')}
        return assets, attrs
    lo = VER.get(v, 'proto:tls1.2')
    vers = ORDER[ORDER.index(lo):]
    assets |= set(vers)
    if 'proto:tls1.2' in vers or 'proto:tls1.1' in vers:
        assets |= {'suite:' + s for s in expand(kv.get('ciphers', 'DEFAULT'))}
    if 'proto:tls1.3' in vers:
        assets |= {'suite:' + s for s in (kv['ciphers_tls1.3'].split(':') if 'ciphers_tls1.3' in kv else TLS13_DEFAULT)}
    assets |= {'group:' + g for g in GROUPS_DEFAULT}
    if any(a.startswith('certkey:RSA') for a in assets):
        assets |= {'sigalg:' + s for s in SIGALGS_DEFAULT_RSA}
    return assets, attrs
