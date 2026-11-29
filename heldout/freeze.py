#!/usr/bin/env python3
"""Freeze manifest for the held-out evaluation (enforced by run_heldout.py).

Covers: held-out scenarios; verifier, monitor and harness source; evaluation protocol; Python
and package versions; Mosquitto source revision and binary; the OpenSSL libraries the broker
links, the provider list and the system OpenSSL configuration; the policy version.
Integrity check under a trusted-researcher model, not cryptographic authentication: commit
FROZEN.json (or record its sha256 elsewhere) BEFORE running.

Usage: freeze.py [--scenarios DIR] [--out FILE]
"""
import argparse, datetime, hashlib, json, os, pathlib, platform, re, subprocess as sp, sys

H = pathlib.Path(__file__).resolve().parent; ROOT = H.parent
IMPLEMENTATION = ['cryptoclaim/*.py', 'cryptoclaim/libinv.c', 'monitor/cv_monitor.c', 'monitor/analyse_log.py',
                  'experiments/run_e2e.py', 'heldout/run_heldout.py', 'heldout/freeze.py', 'heldout/PROTOCOL.md',
                  'scripts/fetch_build_mosquitto.sh', 'requirements.txt']


def sha(p): return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def run(a, **kw):
    try: return sp.run(a, capture_output=True, text=True, **kw).stdout.strip()
    except OSError: return ''


def _conf_files(path, seen=None):
    """The OpenSSL config file and every file it pulls in via .include (recursively), with hashes."""
    seen = {} if seen is None else seen
    p = pathlib.Path(path)
    if not p.exists():
        raise SystemExit(f'freeze: OpenSSL configuration {p} does not exist')
    if p.is_dir():
        for q in sorted(p.glob('*.cnf')) + sorted(p.glob('*.conf')): _conf_files(q, seen)
        return seen
    if str(p) in seen: return seen
    seen[str(p)] = sha(p)
    for line in p.read_text(errors='replace').splitlines():
        m = re.match(r'\s*\.include\s*=?\s*(\S+)', line)
        if m:
            inc = pathlib.Path(os.path.expandvars(m.group(1)))
            _conf_files(inc if inc.is_absolute() else p.parent / inc, seen)
    return seen


def manifest(scenarios):
    """Fails closed: any required binary, library or configuration that cannot be found aborts."""
    sys.path.insert(0, str(ROOT))
    from cryptoclaim import engine
    mosq = pathlib.Path(os.environ.get('MOSQUITTO_SRC', str(ROOT / '.work/mosquitto')))
    required = {'broker': mosq / 'src/mosquitto', 'publisher': mosq / 'client/mosquitto_pub',
                'password_tool': mosq / 'apps/mosquitto_passwd/mosquitto_passwd', 'libmosquitto': mosq / 'lib/libmosquitto.so.1'}
    ossl = sp.run(['which', 'openssl'], capture_output=True, text=True).stdout.strip()
    if ossl: required['openssl_cli'] = pathlib.Path(os.path.realpath(ossl))
    missing = [k for k, v in required.items() if not pathlib.Path(v).exists()] + ([] if ossl else ['openssl_cli'])
    if missing:
        raise SystemExit(f'freeze: required binaries missing: {missing} (MOSQUITTO_SRC={mosq})')
    rev = run(['git', '-C', str(mosq), 'rev-parse', 'HEAD'])
    if not rev:
        raise SystemExit(f'freeze: cannot determine Mosquitto source revision in {mosq}')
    scen = {}
    for d in sorted(p for p in pathlib.Path(scenarios).iterdir() if p.is_dir() and (p / 'scenario.json').exists()):
        for f in sorted(x for x in d.rglob('*') if x.is_file()):
            scen[str(f.relative_to(scenarios))] = sha(f)
    impl = {str(f.relative_to(ROOT)): sha(f) for pat in IMPLEMENTATION for f in sorted(ROOT.glob(pat))}
    libs = {}
    for line in run(['ldd', str(required['broker'])]).splitlines():
        m = re.search(r'(lib(ssl|crypto)\S*) => (\S+)', line)
        if m: libs[m.group(3)] = sha(m.group(3))
    if not any('libssl' in k for k in libs) or not any('libcrypto' in k for k in libs):
        raise SystemExit(f'freeze: broker does not link libssl and libcrypto: {libs}')
    pkgs = {}
    from importlib.metadata import version, PackageNotFoundError
    for name in ('cyclonedx-python-lib', 'jsonschema', 'pytest'):
        try: pkgs[name] = version(name)
        except PackageNotFoundError: raise SystemExit(f'freeze: Python package {name} not installed')
    # effective OpenSSL configuration: OPENSSL_CONF if set, else the compiled-in default; with includes
    d = run(['openssl', 'version', '-d']).split('"')
    conf = os.environ.get('OPENSSL_CONF') or (str(pathlib.Path(d[1]) / 'openssl.cnf') if len(d) > 1 else None)
    if not conf: raise SystemExit('freeze: cannot determine the effective OpenSSL configuration')
    mdir = run(['openssl', 'version', '-m']).split('"')
    mods = {}
    if len(mdir) > 1 and pathlib.Path(mdir[1]).is_dir():
        mods = {str(q): sha(q) for q in sorted(pathlib.Path(mdir[1]).glob('*.so'))}
    m = {'scenarios': scen, 'implementation': impl,
         'python': {'version': platform.python_version(), 'packages': pkgs},
         'mosquitto': {'git_rev': rev, 'binaries': {k: sha(v) for k, v in required.items() if k != 'openssl_cli'}},
         'openssl': {'version': run(['openssl', 'version', '-a']), 'cli_sha256': sha(required['openssl_cli']), 'linked_libraries': libs,
                     'providers': run(['openssl', 'list', '-providers']), 'provider_modules': mods,
                     'effective_config': conf, 'config_files': _conf_files(conf), 'OPENSSL_CONF': os.environ.get('OPENSSL_CONF'),
                     'OPENSSL_MODULES': os.environ.get('OPENSSL_MODULES')},
         'policy': {'version': engine.POLICY_VERSION, 'sources': engine.POLICY_SOURCES}}
    return m


def digest(m): return hashlib.sha256(json.dumps(m, sort_keys=True).encode()).hexdigest()


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--scenarios', default=str(H / 'scenarios')); ap.add_argument('--out', default=str(H / 'FROZEN.json'))
    ap.add_argument('--allow-invalid-scenarios', action='store_true', help='development smoke test only: freeze even if a scenario.json is not valid JSON')
    a = ap.parse_args()
    bad = []
    for sj in sorted(pathlib.Path(a.scenarios).glob('*/scenario.json')):
        try:
            if not isinstance(json.loads(sj.read_text()), dict): bad.append(f'{sj.parent.name}: not a JSON object')
        except ValueError as e:
            bad.append(f'{sj.parent.name}: {e}')
    if bad and not a.allow_invalid_scenarios:
        raise SystemExit('freeze: scenario files are not valid JSON (fix them before freezing; labels must be countable):\n  ' + '\n  '.join(bad))
    m = manifest(a.scenarios)
    if not m['scenarios']: raise SystemExit(f'no scenarios (directories with scenario.json) in {a.scenarios}')
    out = {'frozen_at': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'sha256': digest(m), 'manifest': m}
    pathlib.Path(a.out).write_text(json.dumps(out, indent=1))
    print(f"frozen {len(m['scenarios'])} scenario files, {len(m['implementation'])} implementation files; sha256={out['sha256']}\nCommit {a.out} before running.")
