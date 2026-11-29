"""Collect device evidence from an extracted root filesystem.

Produces: components (with version/license/hash evidence and how each was obtained), file
ownership, ELF dependency edges, certificates and private keys, AI models and AI runtimes.
Every value carries its evidence source so the report can show *why* it believes something.
"""
import gzip, hashlib, json, os, pathlib, re, subprocess as sp
from email.parser import HeaderParser

R = pathlib.Path(__file__).parent / 'rules'
RULES = json.loads((R / 'components.json').read_text())['classifiers']
LICSIG = json.loads((R / 'licenses.json').read_text())['signatures']
MODEL_EXT = {'.onnx': 'onnx', '.tflite': 'tflite', '.gguf': 'gguf', '.safetensors': 'safetensors', '.pt': 'pytorch', '.pth': 'pytorch', '.h5': 'keras', '.keras': 'keras'}


def sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()


def detect_license(text):
    found = []
    for sig, spdx in LICSIG:
        if sig.lower() in text.lower() and spdx not in found: found.append(spdx)
    return ' OR '.join(found) if found else None


def strings(p, minlen=4):
    try:
        return sp.run(['strings', '-a', '-n', str(minlen), str(p)], capture_output=True, text=True, errors='replace').stdout.splitlines()
    except OSError:
        return []


def elf_info(p):
    out = sp.run(['readelf', '-dW', str(p)], capture_output=True, text=True, errors='replace').stdout
    needed = re.findall(r'\(NEEDED\).*\[(.+?)\]', out); soname = re.findall(r'\(SONAME\).*\[(.+?)\]', out)
    stripped = '.symtab' not in sp.run(['readelf', '-SW', str(p)], capture_output=True, text=True, errors='replace').stdout
    return {'needed': needed, 'soname': soname[0] if soname else None, 'stripped': stripped}


def dpkg_packages(root):
    st = root / 'var/lib/dpkg/status'
    pkgs = {}
    if not st.exists(): return pkgs
    for block in st.read_text(errors='replace').split('\n\n'):
        f = HeaderParser().parsestr(block)
        if not f.get('Package') or 'installed' not in (f.get('Status') or ''): continue
        name = f['Package']; arch = f.get('Architecture', '')
        lst = root / f'var/lib/dpkg/info/{name}:{arch}.list'
        if not lst.exists(): lst = root / f'var/lib/dpkg/info/{name}.list'
        files = [l.strip() for l in lst.read_text().splitlines() if l.strip()] if lst.exists() else []
        doc = root / 'usr/share/doc' / name
        lic, chl = None, None
        if (doc / 'copyright').exists(): lic = detect_license((doc / 'copyright').read_text(errors='replace'))
        if (doc / 'changelog.Debian.gz').exists():
            chl = gzip.decompress((doc / 'changelog.Debian.gz').read_bytes()).decode(errors='replace')
        pkgs[name] = {'name': name, 'version': f.get('Version'), 'source': (f.get('Source') or name).split()[0],
                      'files': files, 'license': lic, 'license_source': str(doc / 'copyright') if lic else None,
                      'changelog_cves': sorted(set(re.findall(r'CVE-\d{4}-\d+', chl))) if chl else None,
                      'depends': [d.strip().split()[0].split(':')[0] for d in (f.get('Depends') or '').replace('|', ',').split(',') if d.strip()]}
    return pkgs


def python_dists(root):
    out = {}
    for meta in root.rglob('*.dist-info/METADATA'):
        h = HeaderParser().parsestr(meta.read_text(errors='replace'))
        lic = h.get('License-Expression') or h.get('License')
        if lic and h.get('License') and not h.get('License-Expression'): lic = detect_license(lic + ' License') or detect_license(lic) or lic
        cls = [v for k, v in h.items() if k == 'Classifier' and v.startswith('License ::')]
        if not lic and cls: lic = detect_license(cls[0].split('::')[-1].strip() + ' License') or cls[0].split('::')[-1].strip()
        out[h['Name'].lower()] = {'name': h['Name'].lower(), 'version': h.get('Version'), 'license': lic, 'path': str(meta.parent.relative_to(root))}
    return out


def model_kind(p):
    try:
        with open(p, 'rb') as f: head = f.read(16)
    except OSError:
        return None
    if head[4:8] == b'TFL3': return 'tflite'
    if head[:4] == b'GGUF': return 'gguf'
    if head[:8] == b'\x89HDF\r\n\x1a\n' and p.suffix in ('.h5', '.keras'): return 'keras'
    if p.suffix == '.onnx' and head[:1] == b'\x08': return 'onnx'        # protobuf field 1 (ir_version), varint
    if p.suffix == '.safetensors' and len(head) >= 9 and head[8:9] == b'{': return 'safetensors'
    if p.suffix in ('.pt', '.pth') and head[:2] == b'PK': return 'pytorch'
    return None


def onnx_meta(p):
    try:
        import onnx
        m = onnx.load(str(p), load_external_data=False)
        return {'producer': m.producer_name, 'producer_version': m.producer_version, 'ir_version': m.ir_version,
                'opset': [o.version for o in m.opset_import], 'graph': m.graph.name,
                'inputs': [i.name for i in m.graph.input], 'outputs': [o.name for o in m.graph.output],
                'metadata_props': {x.key: x.value for x in m.metadata_props}}
    except Exception as e:  # onnx not installed or not parseable: format still detected by magic
        return {'parse_error': type(e).__name__}


def collect(root):
    root = pathlib.Path(root)
    ev = {'root': str(root), 'components': {}, 'edges': set(), 'elf': {}, 'certs': [], 'keys': [], 'models': [], 'runtimes': {}, 'notes': []}
    pkgs = dpkg_packages(root); dists = python_dists(root)
    owner = {}
    for p in pkgs.values():
        ev['components'][p['name']] = {'name': p['name'], 'version': p['version'], 'type': 'library', 'ecosystem': 'deb',
                                       'source': p['source'], 'license': p['license'], 'license_source': p['license_source'],
                                       'changelog_cves': p['changelog_cves'], 'files': [], 'evidence': ['var/lib/dpkg/status']}
        for f in p['files']: owner[f.lstrip('/')] = p['name']
    if not pkgs: ev['notes'].append('no package database (var/lib/dpkg/status): component versions rely on binary classifiers')
    for d in dists.values():
        ev['components'].setdefault(d['name'], {'name': d['name'], 'version': d['version'], 'type': 'library', 'ecosystem': 'pypi',
                                                'license': d['license'], 'license_source': d['path'], 'files': [], 'evidence': [d['path'] + '/METADATA']})
    soname_owner = {}
    for p in sorted(root.rglob('*')):
        if p.is_symlink() or not p.is_file(): continue
        rel = str(p.relative_to(root))
        try:
            with open(p, 'rb') as f: head = f.read(4)
        except OSError:
            continue
        if head == b'\x7fELF':
            info = elf_info(p); info['sha256'] = sha256(p); ev['elf'][rel] = info
            comp = owner.get(rel)
            if comp is None:
                for r in RULES:
                    m = re.search(r['file_regex'], rel)
                    if not m: continue
                    s = strings(p) if r.get('strings_all') or r.get('version_regex') else []
                    if not all(any(x in line for line in s) for x in r.get('strings_all', [])): continue
                    ver, vsrc = None, None
                    if r.get('version_from') == 'filename': ver, vsrc = m.group('version'), f'filename {rel}'
                    elif r.get('version_regex'):
                        vs = sorted({mm.group(1) for line in s for mm in [re.match(r['version_regex'], line)] if mm})
                        if len(vs) == 1: ver, vsrc = vs[0], f'version string in {rel}'
                        elif vs: ev['notes'].append(f'{r["name"]}: several version strings in {rel}: {vs}; version left unverified')
                    c = ev['components'].setdefault(r['name'], {'name': r['name'], 'version': None, 'type': r.get('kind', 'application'),
                                                                'ecosystem': 'binary', 'purl': r.get('purl'), 'license': None, 'files': [], 'evidence': []})
                    if ver and not c['version']: c['version'], c['version_source'] = ver, vsrc
                    if not c.get('license'):
                        for lf in r.get('license_files', []):
                            if (root / lf).exists():
                                lic = detect_license((root / lf).read_text(errors='replace'))
                                if lic: c['license'], c['license_source'] = lic, lf; break
                    c['evidence'].append(f'classifier {r["name"]} matched {rel}')
                    comp = r['name']
                    if r.get('kind') == 'ai-runtime': ev['runtimes'][r['name']] = {'version': c['version'], 'path': rel}
                    break
            if comp:
                ev['components'][comp]['files'].append({'path': rel, 'sha256': info['sha256'], 'stripped': info['stripped']})
                if info['soname']: soname_owner[info['soname']] = comp
                soname_owner.setdefault(p.name, comp)
            continue
        if p.suffix.lower() in ('.pem', '.crt', '.cer', '.key', '.der') or 'BEGIN' in _peek(p):
            txt = _peek(p, 1 << 16)
            if 'BEGIN CERTIFICATE' in txt or p.suffix.lower() in ('.crt', '.cer', '.der'):
                ev['certs'].append({'path': rel})
            if re.search(r'BEGIN (RSA |EC |ENCRYPTED )?PRIVATE KEY', txt):
                ev['keys'].append({'path': rel, 'encrypted': 'ENCRYPTED' in txt})
        k = model_kind(p) if p.suffix.lower() in MODEL_EXT or p.stat().st_size > 1024 else None
        if k:
            m = {'path': rel, 'format': k, 'sha256': sha256(p), 'size': p.stat().st_size}
            if k == 'onnx': m['onnx'] = onnx_meta(p)
            ev['models'].append(m)
    for d in dists.values():
        if d['name'] in ('onnxruntime', 'tflite-runtime', 'tensorflow', 'llama-cpp-python') and d['name'] not in ev['runtimes']:
            ev['runtimes'][d['name']] = {'version': d['version'], 'path': d['path']}
    for rel, info in ev['elf'].items():   # dependency edges component -> component via DT_NEEDED
        a = owner.get(rel) or next((c for c, v in ev['components'].items() if any(f['path'] == rel for f in v['files'])), None)
        for n in info['needed']:
            b = soname_owner.get(n)
            if a and b and a != b: ev['edges'].add((a, b))
    ev['edges'] = sorted(ev['edges'])
    owned = {f['path'] for c in ev['components'].values() for f in c.get('files', [])}
    ev['unowned_elf'] = [{'path': r, 'sha256': i['sha256'], 'stripped': i['stripped']} for r, i in ev['elf'].items() if r not in owned]
    return ev


def _peek(p, n=4096):
    try:
        with open(p, 'rb') as f: return f.read(n).decode('latin-1')
    except OSError:
        return ''
