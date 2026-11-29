"""Deployment evidence (v0.6): controlled one-candidate TLS probing of a loopback endpoint.

Per protocol version a BASELINE handshake (defaults) establishes a known-good (suite, group,
signature scheme). Each probe then varies exactly ONE parameter and pins the others to the
baseline values; the baseline is repeated after the batch. Per version the result is:
  enabled                 verified handshake, negotiated value == offered value
  rejected_with_controls  alert RECEIVED from the peer, both baseline controls succeeded, the other
                          parameters were pinned to known-good values, and the candidate's
                          prerequisites are compatible with the deployment
  conditionally_rejected  peer alert without those guarantees (rejection under the probe's
                          conditions only; never treated as disabling)
  incompatible            prerequisite not met by the deployment (e.g. ECDSA authentication with
                          an RSA certificate)
  not-applicable          cannot be used at this version (e.g. RSA-PKCS#1 for TLS 1.3 handshake
                          signatures, RFC 8446 4.2.3; ffdhe via supported_groups in TLS 1.2)
  inconclusive            anything else, with a reason (local error, timeout, value differs, ...)
Output formats are validated for OpenSSL 3.0.x clients; other versions are parsed best-effort and
reported as 'parser_profile: unvalidated'.
"""
import re
import subprocess as sp

from . import cbom

GROUPS = ['x25519', 'x448', 'secp256r1', 'secp384r1', 'secp521r1', 'ffdhe2048', 'ffdhe3072', 'ffdhe4096', 'ffdhe6144', 'ffdhe8192']
SIGALGS = ['rsa_pss_rsae_sha256', 'rsa_pss_rsae_sha384', 'rsa_pss_rsae_sha512', 'rsa_pkcs1_sha256', 'rsa_pkcs1_sha384',
           'rsa_pkcs1_sha512', 'ecdsa_secp256r1_sha256', 'ecdsa_secp384r1_sha384', 'ed25519', 'rsa_pkcs1_sha1', 'ecdsa_sha1']
TLS13 = ['TLS_AES_128_GCM_SHA256', 'TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256', 'TLS_AES_128_CCM_SHA256', 'TLS_AES_128_CCM_8_SHA256']
PROTO_FLAG = {'proto:tls1': '-tls1', 'proto:tls1.1': '-tls1_1', 'proto:tls1.2': '-tls1_2', 'proto:tls1.3': '-tls1_3'}
PEER_ALERT = re.compile(r'ssl3_read_bytes:([^:]*?alert [a-z _]+):.*?SSL alert number (\d+)', re.I)   # 'sslv3 alert', 'tlsv1 alert', 'ssl/tls alert'
LOCAL_ERR = re.compile(r'SSL routines:(\w+):([^:]+):', re.I)


def tls12_universe():
    """(openssl_name, iana_name) for every TLS<=1.2 suite the client OpenSSL can offer."""
    out = sp.run(['openssl', 'ciphers', '-stdname', '-tls1_2', 'ALL:COMPLEMENTOFALL:@SECLEVEL=0'], capture_output=True, text=True, check=True).stdout
    res = []
    for line in out.splitlines():
        m = re.match(r'(\S+)\s+-\s+(\S+)\s+(\S+)', line)
        if m and m.group(3) != 'TLSv1.3':
            res.append((m.group(2), m.group(1)))
    hexes = sp.run(['openssl', 'ciphers', '-V', 'ALL:COMPLEMENTOFALL:@SECLEVEL=0'], capture_output=True, text=True, check=True).stdout
    names = dict(res)
    for line in hexes.splitlines():
        m = re.match(r'\s*(0x[0-9A-F]{2},0x[0-9A-F]{2})\s+-\s+(\S+)', line)
        if m and m.group(2) in names:
            cbom.SUITE_IDS[names[m.group(2)]] = m.group(1)
    for s, h in zip(TLS13, ['0x13,0x01', '0x13,0x02', '0x13,0x03', '0x13,0x04', '0x13,0x05']):
        cbom.SUITE_IDS[s] = h
    return res


def _group_of(info):
    if info.get('Negotiated TLS1.3 group'):                       # OpenSSL >= 3.2 format
        return info['Negotiated TLS1.3 group'].strip().lower()
    t = info.get('Server Temp Key', '')
    m = re.match(r'(X25519|X448)', t)
    if m: return m.group(1).lower()
    m = re.match(r'ECDH, (\w+)', t)
    if m: return {'prime256v1': 'secp256r1'}.get(m.group(1), m.group(1))
    m = re.match(r'DH, (\d+) bits', t)
    if m: return 'ffdhe' + m.group(1)
    return None


def _sigalg_of(info):
    st, hu = info.get('Signature type', '') or info.get('Peer signature type', ''), info.get('Hash used', '').lower()
    if '_' in st: return st.strip().lower()                        # newer clients print the scheme name
    if st == 'RSA-PSS': return f'rsa_pss_rsae_{hu}'
    if st == 'RSA': return f'rsa_pkcs1_{hu}'
    if st == 'ECDSA': return {'sha256': 'ecdsa_secp256r1_sha256', 'sha384': 'ecdsa_secp384r1_sha384', 'sha512': 'ecdsa_secp521r1_sha512', 'sha1': 'ecdsa_sha1'}.get(hu)
    if st.lower() == 'ed25519': return 'ed25519'
    return None


def _hs(port, cafile, args, timeout=6):
    try:
        r = sp.run(['openssl', 's_client', '-connect', f'127.0.0.1:{port}', '-brief', '-CAfile', cafile, '-verify_return_error'] + args,
                   input='', capture_output=True, text=True, timeout=timeout)
    except sp.TimeoutExpired:
        return 'inconclusive', {}, 'timeout', {'reason': 'timeout'}
    raw = r.stdout + r.stderr
    info = dict(re.findall(r'^(Protocol version|Ciphersuite|Signature type|Peer signature type|Hash used|Server Temp Key|Negotiated TLS1.3 group|Verification): (.+)$', raw, re.M))
    if r.returncode == 0 and info.get('Verification') == 'OK' and 'Ciphersuite' in info:
        return 'enabled', info, raw, {}
    a = PEER_ALERT.search(raw)
    if a:
        return 'rejected', info, raw, {'peer_alert': a.group(1).strip(), 'alert_number': int(a.group(2))}
    e = LOCAL_ERR.search(raw)
    return 'inconclusive', info, raw, {'reason': f'local:{e.group(1)}:{e.group(2)}' if e else 'no handshake'}


def _verify(outcome, info, detail, kind, want):
    """Downgrade 'enabled' to 'inconclusive' unless the negotiated value is the offered one."""
    if outcome != 'enabled':
        return outcome, detail
    got = {'suite': info.get('Ciphersuite'), 'group': _group_of(info), 'sigalg': _sigalg_of(info)}[kind]
    if got is None:
        return 'inconclusive', {'reason': f'handshake completed without a negotiated {kind} (e.g. static RSA key transport)'}
    if got != want:
        return 'inconclusive', {'reason': f'negotiated {kind} {got} differs from offered {want}'}
    return 'enabled', {}


def _combine(per):
    outs = [o for _, o, _ in per]
    if 'enabled' in outs: return 'enabled'
    app = [o for o in outs if o not in ('not-applicable',)]
    if not app: return 'not-applicable'
    if all(o == 'rejected_with_controls' for o in app): return 'rejected'
    if all(o == 'not-tested' for o in app): return 'not-tested'
    if any(o in ('rejected_with_controls', 'conditionally_rejected') for o in app): return 'conditional'
    if all(o == 'incompatible' for o in app): return 'incompatible'
    return 'inconclusive'


def client_version():
    return sp.run(['openssl', 'version'], capture_output=True, text=True).stdout.strip()


def _cert_key_type(cert):
    return 'EC' if any(a.startswith('certkey:EC') for a in cert) else ('RSA' if any(a.startswith('certkey:RSA') for a in cert) else None)


def _sig_compatible(sa, ktype):
    if sa.startswith('ecdsa'): return ktype == 'EC'
    if sa.startswith('rsa'): return ktype == 'RSA'
    if sa == 'ed25519': return False if ktype in ('RSA', 'EC') else None
    return None


def _suite_auth(iana):
    if '_ECDSA_' in iana: return 'EC'
    if '_RSA_' in iana and '_PSK_' not in iana: return 'RSA'
    return None


def probe(port, cafile, suite_table=None):
    """suite_table: IANA names implemented by the endpoint's loaded libssl (from inventory)."""
    universe12 = tls12_universe()
    rec, controls = [], {}
    cver = client_version()
    cert = cert_assets(port, cafile); ktype = _cert_key_type(cert)

    def add(asset, per, sample_raw=''):
        rec.append({'asset': asset, 'outcome': _combine(per), 'per_version': [{'version': v, 'outcome': o, **d} for v, o, d in per], 'raw': sample_raw[-500:]})

    def baseline(v):
        args = [v] + (['-cipher', 'ALL:@SECLEVEL=0'] if v != '-tls1_3' else [])
        o, i, raw, d = _hs(port, cafile, args)
        return {'ok': o == 'enabled', 'suite': i.get('Ciphersuite'), 'group': _group_of(i), 'sigalg': _sigalg_of(i), 'raw': raw[-300:]}

    def classify(o, d, ok_controls, compatible):
        if o == 'rejected':
            return ('rejected_with_controls' if ok_controls and compatible else 'conditionally_rejected'), d
        return o, d

    # protocol versions: control = a different version that works
    for a, flag in PROTO_FLAG.items():
        args = [flag] + (['-cipher', 'ALL:@SECLEVEL=0'] if flag != '-tls1_3' else [])
        o, i, raw, d = _hs(port, cafile, args)
        rec.append({'asset': a, 'outcome': o, 'per_version': [{'version': flag, 'outcome': o, **d}], 'raw': raw[-500:]})
    enabled = {r['asset'] for r in rec if r['outcome'] == 'enabled'}
    for r in rec:
        if r['outcome'] == 'rejected':
            ctrl = any(x in enabled for x in PROTO_FLAG if x != r['asset'])
            pv = r['per_version'][0]
            spec = pv.get('alert_number') == 70   # protocol_version alert names the version as the reason
            r['outcome'] = 'rejected' if ctrl and spec else 'conditional'
            pv['outcome'] = 'rejected_with_controls' if ctrl and spec else 'conditionally_rejected'
    vers = [(v, a) for v, a in (('-tls1_3', 'proto:tls1.3'), ('-tls1_2', 'proto:tls1.2')) if a in enabled]
    for v, _ in vers:
        controls[v] = {'before': baseline(v)}
    # suites
    for osn, iana in universe12:
        if 'proto:tls1.2' not in enabled:
            add('suite:' + iana, [('-tls1_2', 'not-tested', {'reason': 'TLS 1.2 not enabled'})]); continue
        auth = _suite_auth(iana)
        if auth and ktype and auth != ktype:
            add('suite:' + iana, [('-tls1_2', 'incompatible', {'reason': f'suite authenticates with {auth}; served certificate key is {ktype}'})]); continue
        b = controls['-tls1_2']['before']; args = ['-tls1_2', '-cipher', f'{osn}:@SECLEVEL=0']
        if b['ok'] and b['sigalg'] and auth: args += ['-sigalgs', b['sigalg']]
        o, i, raw, d = _hs(port, cafile, args); o, d2 = _verify(o, i, d, 'suite', osn)
        o, d2 = classify(o, d2 or d, b['ok'], True); add('suite:' + iana, [('-tls1_2', o, d2)], raw)
    for st in TLS13:
        if 'proto:tls1.3' not in enabled:
            add('suite:' + st, [('-tls1_3', 'not-tested', {'reason': 'TLS 1.3 not enabled'})]); continue
        b = controls['-tls1_3']['before']; args = ['-tls1_3', '-ciphersuites', st]
        if b['ok'] and b['group']: args += ['-groups', b['group']]
        if b['ok'] and b['sigalg']: args += ['-sigalgs', b['sigalg']]
        o, i, raw, d = _hs(port, cafile, args); o, d2 = _verify(o, i, d, 'suite', st)
        o, d2 = classify(o, d2 or d, b['ok'], True); add('suite:' + st, [('-tls1_3', o, d2)], raw)
    # groups
    for g in GROUPS:
        per, raw = [], ''
        for v, _ in vers:
            b = controls[v]['before']
            if v == '-tls1_2' and g.startswith('ffdhe'):
                per.append((v, 'not-applicable', {'reason': 'ffdhe groups are not negotiated via supported_groups in TLS 1.2 by OpenSSL 3.0'})); continue
            if v == '-tls1_3':
                args = [v, '-groups', g] + (['-ciphersuites', b['suite']] if b['ok'] and b['suite'] else []) + (['-sigalgs', b['sigalg']] if b['ok'] and b['sigalg'] else [])
            else:
                ec = b['suite'] if b['ok'] and b['suite'] and b['suite'].startswith('ECDHE') else 'ECDHE'
                args = [v, '-groups', g, '-cipher', f'{ec}:@SECLEVEL=0'] + (['-sigalgs', b['sigalg']] if b['ok'] and b['sigalg'] else [])
            o, i, raw, d = _hs(port, cafile, args); o, d2 = _verify(o, i, d, 'group', g)
            o, d2 = classify(o, d2 or d, b['ok'], True); per.append((v, o, d2))
        add('group:' + g, per or [('-', 'not-tested', {'reason': 'no TLS 1.2/1.3'})], raw)
    # signature schemes
    for sa in SIGALGS:
        per, raw = [], ''
        for v, _ in vers:
            b = controls[v]['before']
            if v == '-tls1_3' and (sa.startswith('rsa_pkcs1') or sa.endswith('sha1')):
                per.append((v, 'not-applicable', {'reason': 'not allowed for TLS 1.3 handshake signatures (RFC 8446 4.2.3); may still appear in certificates'})); continue
            comp = _sig_compatible(sa, ktype)
            if comp is False:
                per.append((v, 'incompatible', {'reason': f'scheme needs a different key type than the served {ktype} certificate'})); continue
            if v == '-tls1_3':
                args = [v, '-sigalgs', sa] + (['-ciphersuites', b['suite']] if b['ok'] and b['suite'] else []) + (['-groups', b['group']] if b['ok'] and b['group'] else [])
            else:
                args = [v, '-sigalgs', sa, '-cipher', 'ECDHE:DHE:@SECLEVEL=0'] + (['-groups', b['group']] if b['ok'] and b['group'] else [])
            o, i, raw, d = _hs(port, cafile, args); o, d2 = _verify(o, i, d, 'sigalg', sa)
            o, d2 = classify(o, d2 or d, b['ok'], comp is True); per.append((v, o, d2))
        add('sigalg:' + sa, per or [('-', 'not-tested', {'reason': 'no TLS 1.2/1.3'})], raw)
    # repeat the controls; a failing after-control downgrades every rejection at that version
    for v, _ in vers:
        controls[v]['after'] = baseline(v)
        if not controls[v]['after']['ok']:
            for r in rec:
                for pv in r['per_version']:
                    if pv['version'] == v and pv['outcome'] == 'rejected_with_controls':
                        pv['outcome'] = 'conditionally_rejected'; pv['reason'] = 'baseline control failed after the batch'
                r['outcome'] = _combine([(p['version'], p['outcome'], {}) for p in r['per_version']]) if r['asset'].split(':')[0] in ('suite', 'group', 'sigalg') else r['outcome']
    for a in cert:
        rec.append({'asset': a, 'outcome': 'enabled', 'per_version': [{'version': '-', 'outcome': 'enabled', 'source': 'served certificate'}], 'raw': ''})
    if suite_table is not None:
        for r in rec:
            if r['asset'].startswith('suite:') and r['asset'][6:] not in suite_table and r['outcome'] == 'enabled':
                r['outcome'] = 'inconclusive'; r['per_version'].append({'version': '-', 'outcome': 'inconclusive', 'reason': 'negotiated suite absent from endpoint libssl table: evidence conflict'})
    meta = {'client': cver, 'parser_profile': 'validated' if cver.startswith('OpenSSL 3.0.') else 'unvalidated',
            'controls': {v: {k: {kk: vv for kk, vv in c.items() if kk != 'raw'} for k, c in cs.items()} for v, cs in controls.items()}}
    return rec, meta


def cert_assets(port, cafile):
    r = sp.run(['openssl', 's_client', '-connect', f'127.0.0.1:{port}', '-CAfile', cafile, '-showcerts'], input='', capture_output=True, text=True, timeout=6)
    m = re.search(r'-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----', r.stdout, re.S)
    if not m:
        return set()
    t = sp.run(['openssl', 'x509', '-noout', '-text'], input=m.group(0), capture_output=True, text=True).stdout
    out = set()
    k = re.search(r'Public Key Algorithm: (\S+)', t); b = re.search(r'Public-Key: \((\d+) bit\)', t)
    if k and b:
        out.add(f"certkey:{'RSA' if 'rsa' in k.group(1).lower() else 'EC'}-{b.group(1)}")
    s = re.search(r'Signature Algorithm: (\S+)', t)
    if s:
        out.add('certsig:' + s.group(1))
    return out
