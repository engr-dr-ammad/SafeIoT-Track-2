"""Scoped evidence reconciliation (CryptoClaim v0.5).

Per asset, four predicates from independent evidence:
  presence    P_app: present | unknown            (application binary; never complete)
              P_lib: present | absent | unknown   (loaded libraries; 'absent' only when the
                     library inventory for that class is complete AND the asset identity is
                     canonical, i.e. a name we can recognise; otherwise 'unknown')
  enablement  E: enabled | rejected | unknown     ('rejected' = a peer alert at every applicable
                                                    version; 'excluded' for single-valued assets
                                                    when another value is served)
  execution   X: executed | not-observed          (successful operations only)
  purpose     set of {application, tls13-record, tls12-record, unknown} from call-site / API-usage
              evidence; 'unknown' can never be explained by a declared suite
Asset verdicts (claim-level; computed for the CBOM's scope):
  deployment scope: positive = E enabled or X executed;   negative = E rejected/excluded or P_lib absent
  product scope:    positive = P_app or P_lib present or X executed;  negative = P_lib absent
  CONFLICTING   positive and negative evidence for the same asset
  SUPPORTED     declared, positive
  CONTRADICTED  declared, negative
  UNVERIFIED    declared, neither (or identity ambiguous, or scope missing and verdicts differ)
  UNDECLARED    not declared, positive evidence of presence/use that no declared and *enabled*
                claim explains for the *observed purpose*
  EXPLAINED     not declared, but implied by a declared, enabled suite or password scheme
                with a compatible, evidenced purpose (reported, not counted as support)
  UNATTRIBUTED  not declared, used with (partly) unknown purpose; would be explained by a
                declared, enabled claim only if the unknown uses had that purpose (manual review;
                never counted as support)
  NOT_CLAIMED   not declared, only library capability (informational)
Attribute status is separate: verified | mismatch | unverified | conflicting.
Policy findings are a separate, versioned rule set and never change verdicts.
"""
import re

CANON_ALGS = {f'alg:AES-{k}-{m}' for k in (128, 192, 256) for m in ('GCM', 'CBC', 'CCM', 'CTR', 'ECB', 'OFB', 'CFB', 'XTS')} | \
    {'alg:ChaCha20-Poly1305', 'alg:DES-EDE3-CBC', 'alg:SHA-1', 'alg:SHA-224', 'alg:SHA-256', 'alg:SHA-384', 'alg:SHA-512', 'alg:MD5',
     'alg:SHA3-256', 'alg:SHA3-512'}
CANON_KDF = {'kdf:PBKDF2-HMAC-SHA1', 'kdf:PBKDF2-HMAC-SHA256', 'kdf:PBKDF2-HMAC-SHA512'}
CLASSIC_SUITES = {'TLS_RSA_WITH_3DES_EDE_CBC_SHA', 'TLS_RSA_WITH_RC4_128_SHA', 'TLS_RSA_WITH_RC4_128_MD5', 'TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA', 'TLS_RSA_WITH_DES_CBC_SHA'}
TLS13 = {'TLS_AES_128_GCM_SHA256', 'TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256', 'TLS_AES_128_CCM_SHA256', 'TLS_AES_128_CCM_8_SHA256'}
SINGLE_VALUED = ('certkey', 'certsig')


def kind_of(a):
    return a.split(':', 1)[0]


def implied_algs(suite):
    s = suite.replace('TLS_', '', 1); out = set()
    m = re.search(r'AES_(128|256)_(GCM|CBC|CCM(?:_8)?)', s)
    if m: out.add(f'alg:AES-{m.group(1)}-{m.group(2).split("_")[0]}')
    if 'CHACHA20_POLY1305' in s: out.add('alg:ChaCha20-Poly1305')
    if '3DES_EDE_CBC' in s: out.add('alg:DES-EDE3-CBC')
    h = re.search(r'_(SHA(?:256|384)?|MD5)$', s)
    if h: out.add('alg:' + {'SHA': 'SHA-1', 'SHA256': 'SHA-256', 'SHA384': 'SHA-384', 'MD5': 'MD5'}[h.group(1)])
    return out


def behaviour_assets(summary, main_module, tls_modules=('libssl.so.3',)):
    """Monitor summary -> {asset: {'executed', 'purposes', 'callers', 'completed', 'attrs', 'observations'}}.
    Purpose comes only from evidence: 'application' = call site in the main executable (return
    address resolved by dladdr); 'tls13-record' / 'tls12-record' = API-usage signatures recorded by
    the monitor (RFC 8446 nonce construction; tls-version parameter / TLS1_AAD control);
    everything else is 'unknown'. Record signatures count only when the call site is the loaded
    libssl (tls_modules: basenames of libssl objects the process actually loaded); the same nonce
    pattern from any other module is kept as an observation and the purpose stays 'unknown'.
    A summary with status 'integrity_failure' yields NO behaviour evidence.
    Cross-context key reuse is recorded as an observation only."""
    from .inventory import norm_alg
    out = {}
    if summary.get('status') == 'integrity_failure':
        return out
    SIG = {'tls13-seq-nonce': 'tls13-record', 'tls12-record': 'tls12-record'}
    OBS = {'tls13-seq-nonce': 'TLS-1.3-compatible nonce construction (not from libssl)', 'tls12-record': 'TLS 1.2 record API usage (not from libssl)'}

    def add(a, purpose, caller, completed=0, attrs=None, obs=None):
        e = out.setdefault(a, {'executed': True, 'purposes': set(), 'callers': set(), 'completed': 0, 'attrs': {}, 'observations': set()})
        e['purposes'].add(purpose); e['callers'].add(caller); e['completed'] += completed
        if obs: e['observations'].add(obs)
        for k, v in (attrs or {}).items():
            prev = e['attrs'].get(k)
            e['attrs'][k] = v if prev is None else (prev if prev == v else f'{prev}|{v}')
    for key, st in summary.get('contexts', {}).items():          # 'enc:AES-256-CBC@libssl.so.3#none'
        left, _, sig = key.partition('#'); dc, _, caller = left.partition('@'); d, _, c = dc.partition(':')
        if caller == main_module: purpose, obs = 'application', None
        elif caller in tls_modules: purpose, obs = SIG.get(sig, 'unknown'), None
        else: purpose, obs = 'unknown', OBS.get(sig)
        add('alg:' + norm_alg(c), purpose, caller, st['done'], obs=obs)
    for k in summary.get('cross_context_key_reuse', []):
        dc, _, caller = k.partition('@'); _, _, c = dc.partition(':')
        if 'alg:' + norm_alg(c) in out: out['alg:' + norm_alg(c)]['observations'].add(f'cross-context key reuse ({caller})')
    for key, n in summary.get('digests', {}).items():
        name, _, caller = key.partition('@')
        if n > 0 and caller == main_module:
            add('alg:' + norm_alg(name), 'application', caller, n)
    for k in summary.get('kdf', []):
        add('kdf:PBKDF2-HMAC-' + norm_alg(k['md']).replace('-', ''), 'application', k['caller'], 1, {'iterations': str(k['iter'])})
    return out


def _presence_lib(a, inv):
    k = kind_of(a)
    lib = set(inv.get('lib', {}).get(k, []))
    if a in lib:
        return 'present'                       # positive evidence holds even if the inventory is incomplete
    if inv.get('lib_complete', {}).get(k) is not True:
        return 'unknown'                       # absence only from an inventory declared complete for this class
    canonical = {'suite': lambda: a[6:] in TLS13 or a[6:] in CLASSIC_SUITES or a in set(inv.get('universe', {}).get('suite', [])),
                 'proto': lambda: a in ('proto:tls1', 'proto:tls1.1', 'proto:tls1.2', 'proto:tls1.3'),
                 'group': lambda: a in set(inv.get('universe', {}).get('group', [])) or a[6:] in ('x25519', 'x448', 'secp256r1', 'secp384r1', 'secp521r1') or a[6:].startswith('ffdhe'),
                 'sigalg': lambda: a in set(inv.get('universe', {}).get('sigalg', [])),
                 'alg': lambda: a in CANON_ALGS, 'kdf': lambda: a in CANON_KDF, 'pwhash': lambda: a == 'pwhash:SHA-512-salted'}
    return 'absent' if canonical.get(k, lambda: False)() else 'unknown'


def _enablement(a, deployment):
    st = deployment.get(a)
    if st is not None:
        return {'enabled': 'enabled', 'rejected': 'rejected'}.get(st, 'unknown')
    k = kind_of(a)
    if k in SINGLE_VALUED and any(kind_of(x) == k and s == 'enabled' for x, s in deployment.items()):
        return 'excluded'
    return 'unknown'


def _verdict(declared, positive, negative, explained, scope_kind):
    if positive and negative: return 'CONFLICTING'
    if declared: return 'SUPPORTED' if positive else ('CONTRADICTED' if negative else 'UNVERIFIED')
    if positive: return 'EXPLAINED' if explained else 'UNDECLARED'
    return 'NOT_CLAIMED'


def reconcile(claims, inv, deployment, behaviour, scope, declared_attrs=None, deploy_attrs=None, ambiguous=(), unsupported=()):
    """claims: set of asset ids; inv: inventory dict; deployment: {asset: state};
    behaviour: behaviour_assets(); scope: 'product' | 'deployment' | None."""
    declared_attrs = declared_attrs or {}; deploy_attrs = deploy_attrs or {}
    claims = set(claims)
    enabled_claims = {c for c in claims if _enablement(c, deployment) == 'enabled' or (c.startswith(('kdf:', 'pwhash:')) and deployment.get(c) == 'enabled')}
    implied = set()
    for c in enabled_claims:
        if c.startswith('suite:'): implied |= {(x, p) for x in implied_algs(c[6:]) for p in (('tls13-record',) if c[6:] in TLS13 else ('tls12-record',))}
        if c == 'pwhash:SHA-512-salted' or c.startswith('kdf:PBKDF2-HMAC-SHA512'): implied.add(('alg:SHA-512', 'application'))
    app = set(inv.get('app_present', []))
    universe = claims | {a for a, s in deployment.items() if s == 'enabled'} | set(behaviour) | app
    rows = []
    for a in sorted(universe):
        D = a in claims
        P_app = 'present' if a in app else 'unknown'
        P_lib = _presence_lib(a, inv)
        E = _enablement(a, deployment)
        b = behaviour.get(a); X = 'executed' if b and b['executed'] else 'not-observed'
        purposes = sorted(b['purposes']) if b else []
        explained = bool(purposes) and all((a, p) in implied for p in purposes)
        known = [p for p in purposes if p != 'unknown']
        implied_any = any((a, p) in implied for p in ('tls13-record', 'tls12-record', 'application'))
        unattributed = (not explained) and 'unknown' in purposes and all((a, p) in implied for p in known) and implied_any
        reasons = []
        per = {}
        for sc in ('deployment', 'product'):
            if sc == 'deployment':
                pos = E == 'enabled' or X == 'executed'; neg = E in ('rejected', 'excluded') or P_lib == 'absent'
            else:
                pos = P_app == 'present' or P_lib == 'present' or X == 'executed' or E == 'enabled'; neg = P_lib == 'absent'
            v = _verdict(D, pos, neg, explained, sc)
            if v == 'UNDECLARED' and unattributed: v = 'UNATTRIBUTED'
            if sc == 'product' and v == 'UNDECLARED' and P_app != 'present' and X != 'executed' and E != 'enabled':
                v = 'NOT_CLAIMED'   # library capability alone is not an undeclared product asset
            per[sc] = v
        if scope in per:
            verdict = per[scope]
        else:
            verdict = per['deployment'] if per['deployment'] == per['product'] else ('UNVERIFIED' if D else 'NOT_CLAIMED')
            reasons.append('CBOM scope missing or unknown')
        if D and a in ambiguous and verdict in ('SUPPORTED', 'CONTRADICTED'):
            reasons.append('asset identity ambiguous in CBOM'); verdict = 'UNVERIFIED'
        if E == 'rejected' and X == 'executed': reasons.append('executed although rejected by every deployment probe')
        if P_lib == 'absent' and (X == 'executed' or E == 'enabled'): reasons.append('used although absent from loaded-library inventory')
        if P_lib == 'absent' and D and verdict == 'CONTRADICTED': reasons.append('not implemented by the loaded library')
        if E in ('rejected', 'excluded') and D and verdict == 'CONTRADICTED': reasons.append('rejected under every probed condition' if E == 'rejected' else 'a different value is served')
        if D and verdict == 'UNVERIFIED' and deployment.get(a) in ('conditional', 'incompatible', 'not-applicable'):
            reasons.append({'conditional': 'rejected only under uncontrolled conditions (not treated as disabling)',
                            'incompatible': 'prerequisite not met by the deployment (e.g. certificate key type)',
                            'not-applicable': 'not applicable at the enabled protocol versions'}[deployment.get(a)])
        if D and verdict == 'UNVERIFIED' and kind_of(a) == 'suite' and deployment.get(a) == 'not-tested':
            reasons.append('not testable: every protocol version that could carry it was rejected (indirect evidence, not treated as disabling)')
        if verdict == 'UNDECLARED' and b and 'unknown' in purposes: reasons.append('purpose unknown and no declared, enabled claim implies this algorithm')
        if verdict == 'UNATTRIBUTED': reasons.append('used with unknown purpose (no API-usage signature, e.g. single-record context); a declared, enabled suite would explain it only if this were record protection - manual review')
        if b and b.get('observations'): reasons += sorted(b['observations'])
        # attributes
        obs = {**deploy_attrs.get(a, {})}; bobs = (b or {}).get('attrs', {})
        attr_status = {}
        for k, want in declared_attrs.get(a, {}).items():
            d_val, b_val = obs.get(k), bobs.get(k)
            if d_val is not None and b_val is not None and str(d_val) != str(b_val): attr_status[k] = {'status': 'conflicting', 'declared': want, 'deployment': d_val, 'behaviour': b_val}
            elif b_val is None and d_val is None: attr_status[k] = {'status': 'unverified', 'declared': want}
            else:
                got = b_val if b_val is not None else d_val
                attr_status[k] = {'status': 'verified' if str(got) == str(want) else 'mismatch', 'declared': want, 'observed': got, 'source': 'behaviour' if b_val is not None else 'deployment'}
        rows.append({'asset': a, 'declared': D, 'region': f'{int(D)}{int(P_app == "present" or P_lib == "present")}{int(E == "enabled" or X == "executed")}',
                     'P_app': P_app, 'P_lib': P_lib, 'E': E, 'X': X, 'purposes': purposes, 'verdict': verdict,
                     'verdict_by_scope': per, 'attributes': attr_status, 'observed_attributes': {**obs, **bobs}, 'reasons': reasons})
    for u in unsupported:
        rows.append({'asset': f'unsupported:{u}', 'declared': True, 'region': '100', 'verdict': 'UNVERIFIED', 'reasons': ['unsupported CycloneDX construct: not verified'],
                     'P_app': 'unknown', 'P_lib': 'unknown', 'E': 'unknown', 'X': 'not-observed', 'purposes': [], 'verdict_by_scope': {}, 'attributes': {}, 'observed_attributes': {}})
    counts, attr_counts = {}, {}
    for r in rows:
        counts[r['verdict']] = counts.get(r['verdict'], 0) + 1
        for s in r['attributes'].values(): attr_counts[s['status']] = attr_counts.get(s['status'], 0) + 1
    return {'scope': scope, 'counts': counts, 'attribute_counts': attr_counts, 'assets': rows}


DISCREPANCY = ('UNDECLARED', 'CONTRADICTED', 'CONFLICTING')

POLICY_VERSION = 'cryptoclaim-policy-2026.11.28c'
POLICY_SOURCES = {
    'SP800-52r2': 'NIST SP 800-52 Rev. 2 (2019), TLS server guidance',
    'SP800-132': 'NIST SP 800-132 (2010), PBKDF for storage applications; recommends >= 1,000 iterations',
    'OWASP-PSCS': 'OWASP Password Storage Cheat Sheet, read 2026-11-28: PBKDF2-HMAC-SHA512 220,000 iterations (chosen advisory threshold)',
    'OWASP-ASVS-5.0.0': 'OWASP ASVS 5.0.0 (May 2025), V11.4.2 L2 and Appendix C: PBKDF2-HMAC-SHA-512 iterations >= 210,000',
}


def policy(rows, nonce_status):
    """Context-specific findings. Severity words: 'below-recommendation' (advisory), 'weak', 'info'."""
    f = []
    live = {r['asset']: r for r in rows if r.get('E') == 'enabled' or r.get('X') == 'executed'}
    for a, r in live.items():
        if a in ('proto:tls1', 'proto:tls1.1'): f.append(('weak', a, 'SP800-52r2', 'TLS < 1.2 enabled on a server'))
        if a.startswith('suite:TLS_RSA_WITH'): f.append(('weak', a, 'SP800-52r2', 'static-RSA key transport: no forward secrecy'))
        elif a.startswith('suite:') and '_CBC_' in a: f.append(('info', a, 'SP800-52r2', 'CBC (non-AEAD) suite enabled'))
        if a.startswith('certkey:RSA-') and a.split('-')[1].isdigit() and int(a.split('-')[1]) < 2048: f.append(('weak', a, 'SP800-52r2', 'RSA key < 2048 bits'))
        if a.startswith('kdf:PBKDF2') and 'application' in r.get('purposes', []):
            it = r.get('observed_attributes', {}).get('iterations')
            if it and str(it).isdigit():
                it = int(it)
                if it < 1000: f.append(('below-recommendation', a, 'SP800-132', f'password verification uses {it} PBKDF2 iterations; SP 800-132 recommends at least 1,000 (storage applications)'))
                if a.endswith('SHA512') and it < 220000: f.append(('below-recommendation', a, 'OWASP-PSCS', f'{it} < 220,000 iterations for PBKDF2-HMAC-SHA512 password storage'))
                if a.endswith('SHA512') and it < 210000: f.append(('below-recommendation', a, 'OWASP-ASVS-5.0.0', f'{it} < 210,000 iterations (ASVS 5.0.0 V11.4.2, Appendix C)'))
        if a == 'pwhash:SHA-512-salted': f.append(('weak', a, 'OWASP-PSCS', 'single salted SHA-512 is not a password-hashing function (no work factor)'))
    if any(a.startswith('group:') for a in live): f.append(('info', 'group:*', '-', 'no post-quantum or hybrid key-exchange group enabled (none available in OpenSSL 3.0)'))
    if nonce_status == 'repetition_observed': f.append(('weak', 'alg:AEAD', '-', 'AEAD (key, nonce) repetition observed'))
    return {'version': POLICY_VERSION, 'sources': POLICY_SOURCES, 'findings': [{'severity': s, 'asset': a, 'source': src, 'rule': t} for s, a, src, t in f]}
