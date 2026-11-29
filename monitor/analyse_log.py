#!/usr/bin/env python3
"""Summarise a CryptoClaim v0.6 monitor log into behaviour evidence.

Evidence (successful operations only):
  uses / repetitions      AEAD (key, nonce) epochs and repeated tokens, compared ONLY within one
                          token-secret domain: (run, shared secret) or (run, process secret, incl.
                          forked children). Tokens from different domains are never compared.
  contexts                per "dir:cipher@caller#sig": number of contexts and completed operations
                          (CV_CTX); sig is the API-usage purpose signature written by the monitor
  cross_context_key_reuse "dir:cipher@caller" whose key fingerprint occurs in >= 2 contexts of one
                          domain. An observation about reuse, NOT about key lifetime or purpose.
  digests, kdf            successful digest finals; successful/failed PBKDF2 calls
Two kinds of problems are kept apart:
  integrity_errors   the log cannot be trusted as a record: malformed lines or fields, invalid
                     token/key formats, sequence gaps or reordering inside a process, END counters
                     that disagree with the observed events, several run ids, write errors
  coverage_warnings  the log is trustworthy but incomplete: missing CV_END (process killed),
                     unsupported API paths, untracked uses
status: integrity_failure  (any integrity error; no conclusion is drawn)
        repetition_observed | no_repetition_observed | inconclusive (coverage warnings or no uses)
"""
import collections, json, re, sys

LINE = re.compile(r'^(\S+) (\d+) (\d+) (CV_[A-Z_]+)(.*)$')
HEX64, KEYFP, NUM = re.compile(r'^[0-9a-f]{64}$'), re.compile(r'^([0-9a-f]{16}|-)$'), re.compile(r'^\d+$')
REQUIRED = {'CV_START': ('secret',), 'CV_FORK': ('parent',), 'CV_END': ('uses', 'done', 'ctxs', 'write_errors'),
            'CV_USE': ('cipher', 'ivlen', 'ctx', 'key', 'caller', 'token'), 'CV_USE_FAILED': ('cipher', 'ctx'),
            'CV_ALG': ('dir', 'cipher', 'ctx', 'key', 'caller'), 'CV_CTX': ('dir', 'cipher', 'ctx', 'key', 'caller', 'done', 'epochs', 'sig'),
            'CV_DIGEST': ('name', 'caller'), 'CV_DIGEST_COUNT': ('name', 'caller', 'init_ok', 'final_ok'),
            'CV_KDF': ('alg', 'md', 'iter', 'ok', 'caller')}
COVERAGE = ('CV_UNSUPPORTED', 'CV_UNTRACKED_USE')
NUMERIC = {'CV_END': ('uses', 'done', 'ctxs', 'write_errors'), 'CV_USE': ('ivlen', 'ctx'), 'CV_USE_FAILED': ('ctx',), 'CV_ALG': ('ctx',),
           'CV_CTX': ('ctx', 'done', 'epochs'), 'CV_DIGEST_COUNT': ('init_ok', 'final_ok'), 'CV_KDF': ('iter', 'saltlen', 'keylen'), 'CV_FORK': ('parent',)}
SIGNED = re.compile(r'^-?\d+$')


def analyse(text, caller=None):
    """caller: restrict nonce analysis to AEAD uses initiated by this module (counters still checked on all events)."""
    integ, cover = [], []
    runs, procs = set(), {}
    tokens = collections.defaultdict(collections.Counter)       # domain -> token counts
    keyctx = collections.defaultdict(set)                       # (domain, dir, cipher, caller, key) -> {ctx}
    ctxstats = collections.defaultdict(lambda: [0, 0])          # "dir:cipher@caller#sig" -> [contexts, done]
    digests, kdf, kdf_failed, algs = {}, [], [], collections.Counter()
    uses = failed_uses = 0
    for n, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        m = LINE.match(raw)
        if not m:
            integ.append(f'line {n}: unparseable'); continue
        run, pid, sq, kind, rest = m.group(1), m.group(2), int(m.group(3)), m.group(4), m.group(5).strip()
        toks = rest.split()
        kv = dict(x.split('=', 1) for x in toks if '=' in x)
        if kind != 'CV_START' and kind in REQUIRED and any('=' not in x for x in toks):   # START carries free text (versions)
            integ.append(f'line {n}: malformed fields'); continue
        missing = [f for f in REQUIRED.get(kind, ()) if f not in kv]
        if missing:
            integ.append(f'line {n}: {kind} missing {missing}'); continue
        badnum = [f for f in NUMERIC.get(kind, ()) if f in kv and not (SIGNED if (kind, f) == ('CV_KDF', 'iter') else NUM).match(kv[f])]
        if badnum or (kind == 'CV_KDF' and kv['ok'] not in ('0', '1')):
            integ.append(f'line {n}: {kind} non-numeric/invalid {badnum or ["ok"]}'); continue
        runs.add(run)
        p = procs.setdefault(pid, {'run': run, 'start': False, 'end': None, 'seqs': [], 'domain': None, 'uses': 0, 'done': 0, 'ctxs': 0, 'parent': None})
        if p['run'] != run: integ.append(f'pid {pid}: events from several runs')
        if p['end'] is not None: integ.append(f'line {n}: {kind} after CV_END of pid {pid}')
        if not p['seqs'] and kind not in ('CV_START', 'CV_FORK'): integ.append(f'line {n}: first event of pid {pid} is {kind}, not CV_START/CV_FORK')
        if p['seqs'] and kind in ('CV_START', 'CV_FORK'): integ.append(f'line {n}: repeated {kind} for pid {pid}')
        p['seqs'].append(sq)
        if kind == 'CV_START':
            p['start'] = True
            if kv['secret'] == 'FAILED': integ.append(f'pid {pid}: token secret unavailable')
            p['domain'] = (run, 'shared') if kv['secret'] == 'shared' else (run, 'pid', pid)
        elif kind == 'CV_FORK':
            p['start'] = True; p['parent'] = kv['parent']
        elif kind == 'CV_END':
            p['end'] = {f: int(kv[f]) for f in REQUIRED['CV_END']}
        elif kind == 'CV_USE':
            if not HEX64.match(kv['token']) or not KEYFP.match(kv['key']) or not NUM.match(kv['ctx']):
                integ.append(f'line {n}: invalid token/key/ctx format'); continue
            p['uses'] += 1
            if caller and kv['caller'] != caller: continue
            uses += 1; p.setdefault('tok', []).append(kv['token'])
        elif kind == 'CV_USE_FAILED':
            failed_uses += 1
        elif kind == 'CV_ALG':
            if not KEYFP.match(kv['key']) or not NUM.match(kv['ctx']): integ.append(f'line {n}: invalid key/ctx format'); continue
            algs[f"{kv['dir']}:{kv['cipher']}"] += 1
            if kv['key'] != '-': p.setdefault('keys', []).append((kv['dir'], kv['cipher'], kv['caller'], kv['key'], kv['ctx']))
        elif kind == 'CV_CTX':
            if not KEYFP.match(kv['key']) or not NUM.match(kv['done']) or kv['sig'] not in ('tls13-seq-nonce', 'tls12-record', 'none'):
                integ.append(f'line {n}: invalid CV_CTX fields'); continue
            p['done'] += int(kv['done']); p['ctxs'] += 1
            st = ctxstats[f"{kv['dir']}:{kv['cipher']}@{kv['caller']}#{kv['sig']}"]; st[0] += 1; st[1] += int(kv['done'])
        elif kind == 'CV_DIGEST_COUNT':
            digests[f"{kv['name']}@{kv['caller']}"] = digests.get(f"{kv['name']}@{kv['caller']}", 0) + int(kv['final_ok'])
        elif kind == 'CV_KDF':
            e = {'alg': kv['alg'], 'md': kv['md'], 'iter': int(kv['iter']), 'caller': kv['caller']}
            (kdf if kv['ok'] == '1' else kdf_failed).append(e)
        elif kind in COVERAGE:
            cover.append(f'{kind} {rest}')
        elif kind == 'CV_MONITOR_ERROR':
            integ.append(f'monitor error: {rest}')
    # ---- process-level integrity ----
    if not procs: cover.append('empty log')
    if len(runs) > 1: integ.append(f'several run ids in one log: {sorted(runs)}')
    for pid, p in procs.items():
        if p['domain'] is None and p['parent'] in procs:
            p['domain'] = procs[p['parent']]['domain']              # forked child inherits the secret
        if not p['start']: integ.append(f'pid {pid}: no CV_START/CV_FORK')
        s = p['seqs']
        if s != list(range(s[0], s[0] + len(s))) or (p['start'] and s[0] != 0): integ.append(f'pid {pid}: sequence gap or reorder')
        if p['end'] is None:
            cover.append(f'pid {pid}: no CV_END (process terminated abnormally or log truncated at end)')
        else:
            e = p['end']
            if e['write_errors']: integ.append(f'pid {pid}: {e["write_errors"]} log write errors')
            for f in ('uses', 'done', 'ctxs'):
                if e[f] != p[f]: integ.append(f'pid {pid}: CV_END {f}={e[f]} but {p[f]} observed')
        for t in p.get('tok', []):
            tokens[p['domain'] or ('?', pid)][t] += 1
        for (d, c, who, k, ctx) in p.get('keys', []):
            keyctx[(p['domain'] or ('?', pid), d, c, who, k)].add((pid, ctx))
    reps = sum(c - 1 for dom in tokens.values() for c in dom.values() if c > 1)
    reuse = sorted({f'{d}:{c}@{who}' for (dom, d, c, who, k), ctxs in keyctx.items() if len(ctxs) >= 2})
    if integ: status = 'integrity_failure'
    elif reps: status = 'repetition_observed'
    elif cover or not uses: status = 'inconclusive'
    else: status = 'no_repetition_observed'
    completed = collections.Counter()
    for k, (nctx, done) in ctxstats.items():
        completed[k.split('#')[0]] += done
    return {'status': status, 'uses': uses, 'failed_uses': failed_uses, 'repetitions': reps, 'token_domains': len(tokens),
            'contexts': {k: {'contexts': v[0], 'done': v[1]} for k, v in sorted(ctxstats.items())}, 'completed': dict(completed),
            'algorithms': dict(algs), 'cross_context_key_reuse': reuse, 'digests': digests, 'kdf': kdf, 'kdf_failed': kdf_failed,
            'processes': len(procs), 'integrity_errors': sorted(set(integ)), 'coverage_warnings': sorted(set(cover)),
            'warnings': sorted(set(integ)) + sorted(set(cover)),
            'assurance': 'finite observation of hooked EVP calls; not proof of absence'}


if __name__ == '__main__':
    print(json.dumps(analyse(open(sys.argv[1]).read(), sys.argv[2] if len(sys.argv) > 2 else None), indent=2))
