"""Inventory evidence (v0.5): what the artifact contains, kept in four separate predicates.

  app_present  the application binary itself references the asset (imports, digest-name
               strings, constant signatures). Never complete: absence here proves nothing.
  lib[class]   capabilities of the libraries the RUNNING process actually loaded (found via
               /proc/<pid>/maps, queried by dlopen'ing those exact files under the process's
               environment): libssl suite table (security level 0), protocol versions,
               groups and signature schemes accepted by the library, provider ciphers,
               digests and KDFs. Complete for the candidate lists queried.
  libraries    path and SHA-256 of every loaded crypto library.
TLS-suite availability and algorithm availability are distinct: a provider can implement
DES-EDE3-CBC while libssl implements no 3DES cipher suite.
"""
import hashlib
import json
import os
import pathlib
import re
import subprocess as sp
import tempfile

from . import probe

HERE = pathlib.Path(__file__).resolve().parent
CRYPTO_LIBS = re.compile(r'(libssl|libcrypto|libmbedtls|libmbedcrypto|libwolfssl|libgnutls|libnettle|libgcrypt|libsodium)[^/]*\.so[^/]*$')
SIGNATURES = {
    'alg:AES': bytes.fromhex('637c777bf26b6fc53001672bfed7ab76'),
    'alg:SHA-256': bytes.fromhex('982f8a4291443771cffbc0b5a5dbb5e9'),
    'alg:SHA-512': bytes.fromhex('22ae28d7982f8a42cd65ef23914437712f3b4dec'),
    'alg:SHA-1': bytes.fromhex('0123456789abcdeffedcba9876543210f0e1d2c3'),
    'alg:MD5': bytes.fromhex('78a46ad756b7c7e8db702024eecebdc1'),
    'alg:ChaCha20': b'expand 32-byte k',
}
SYMBOL_MAP = {'PKCS5_PBKDF2_HMAC': 'kdf:PBKDF2-HMAC', 'EVP_PBE_scrypt': 'kdf:scrypt', 'RAND_bytes': 'rng:OpenSSL-DRBG', 'SSL_CTX_new': 'api:tls',
              'MD5': 'alg:MD5', 'SHA1': 'alg:SHA-1', 'SHA256': 'alg:SHA-256', 'SHA512': 'alg:SHA-512'}
DIGEST_NAMES = {'sha512': 'alg:SHA-512', 'sha256': 'alg:SHA-256', 'sha1': 'alg:SHA-1', 'md5': 'alg:MD5', 'sha384': 'alg:SHA-384'}
_ALG = {'SHA2-512': 'SHA-512', 'SHA512': 'SHA-512', 'SHA-512': 'SHA-512', 'SHA2-256': 'SHA-256', 'SHA256': 'SHA-256', 'SHA-256': 'SHA-256',
        'SHA2-384': 'SHA-384', 'SHA384': 'SHA-384', 'SHA-384': 'SHA-384', 'SHA1': 'SHA-1', 'SHA-1': 'SHA-1', 'MD5': 'MD5', 'CHACHA20-POLY1305': 'ChaCha20-Poly1305'}


def norm_alg(name):
    u = name.upper()
    return _ALG.get(u, u if (u.startswith('AES') or u.startswith('DES') or u.startswith('ARIA') or u.startswith('CAMELLIA')) else name)


def loaded_libraries(pid):
    libs = {}
    for line in open(f'/proc/{pid}/maps'):
        parts = line.split()
        if len(parts) >= 6 and CRYPTO_LIBS.search(parts[-1]):
            libs[parts[-1]] = None
    return [{'path': p, 'sha256': hashlib.sha256(open(p, 'rb').read()).hexdigest()} for p in sorted(libs)]


_HELPER = None


def _helper():
    global _HELPER
    if _HELPER is None:
        d = pathlib.Path(tempfile.mkdtemp(prefix='cc-libinv-'))
        sp.run(['gcc', '-O2', str(HERE / 'libinv.c'), '-o', str(d / 'libinv'), '-ldl'], check=True)
        _HELPER = d / 'libinv'
    return str(_HELPER)


def library_capabilities(libs, env):
    lc = next((l['path'] for l in libs if 'libcrypto' in l['path']), None)
    ls = next((l['path'] for l in libs if 'libssl' in l['path']), None)
    if not (lc and ls):
        return None
    r = sp.run([_helper(), lc, ls, ','.join(probe.GROUPS), ','.join(probe.SIGALGS)], capture_output=True, text=True, env=env, check=True)
    d = json.loads(r.stdout)
    algs = {'alg:' + norm_alg(n) for n in d['ciphers'] + d['digests'] if not n[0].isdigit()}
    kdfs = set()
    if 'PBKDF2' in d['kdfs']:
        for h in ('SHA-1', 'SHA-256', 'SHA-512'):
            if 'alg:' + h in algs: kdfs.add('kdf:PBKDF2-HMAC-' + h.replace('-', ''))
    pw = {'pwhash:SHA-512-salted'} if 'alg:SHA-512' in algs else set()
    return {'version': d['version'],
            'lib': {'suite': {'suite:' + s for s in d['suites']}, 'proto': set(d['protocols']), 'group': {'group:' + g for g in d['groups']},
                    'sigalg': {'sigalg:' + s for s in d['sigalgs']}, 'alg': algs, 'kdf': kdfs, 'pwhash': pw},
            'universe': {'group': {'group:' + g for g in probe.GROUPS}, 'sigalg': {'sigalg:' + s for s in probe.SIGALGS}}}


def constant_scan(path):
    data = open(path, 'rb').read()
    return sorted(a for a, sig in SIGNATURES.items() if sig in data)


def app_inventory(binary):
    syms = set(re.findall(r'^\s+U (\S+?)(?:@\S+)?$', sp.run(['nm', '-D', binary], capture_output=True, text=True).stdout, re.M))
    strings = set(sp.run(['strings', '-n', '3', binary], capture_output=True, text=True).stdout.split())
    present, why = set(), {}

    def add(a, reason):
        present.add(a); why.setdefault(a, []).append(reason)
    for s in syms:
        if s in SYMBOL_MAP: add(SYMBOL_MAP[s], f'imports {s}')
    if 'EVP_get_digestbyname' in syms or 'EVP_DigestInit_ex' in syms:
        for s, a in DIGEST_NAMES.items():
            if s in strings: add(a, f'digest name "{s}" with EVP digest API')
    if 'kdf:PBKDF2-HMAC' in present and 'alg:SHA-512' in present:
        add('kdf:PBKDF2-HMAC-SHA512', 'PBKDF2 import + "sha512" (pairing inferred from co-occurrence)')
    for a in constant_scan(binary): add(a, 'constant signature')
    return present, why


def analyse(binary, pid, env):
    """Full inventory for a running process `pid` started from `binary` with environment `env`."""
    present, why = app_inventory(binary)
    libs = loaded_libraries(pid)
    caps = library_capabilities(libs, env)
    return {'binary': binary, 'binary_sha256': hashlib.sha256(open(binary, 'rb').read()).hexdigest(), 'libraries': libs,
            'library_version': caps['version'] if caps else None, 'app_present': sorted(present), 'app_reasons': why,
            'lib': {k: sorted(v) for k, v in caps['lib'].items()} if caps else {},
            'lib_complete': {k: True for k in caps['lib']} if caps else {}}
