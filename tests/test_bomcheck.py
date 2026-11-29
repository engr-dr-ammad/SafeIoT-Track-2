"""Unit tests for bomcheck (self-contained: no device image or broker needed)."""
import datetime as dt, gzip, io, json, os, pathlib, subprocess as sp, sys, tarfile
import pytest
ROOT = pathlib.Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT))
from bomcheck import aibom, cdx, certs, evidence, extract, sbom, vuln
from bomcheck.findings import TAXONOMY

NOW = dt.datetime(2026, 11, 30, tzinfo=dt.timezone.utc)


def mkroot(tmp, files):
    r = tmp / 'root'
    for rel, data in files.items():
        p = r / rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(data if isinstance(data, bytes) else data.encode())
    return r


# ---------------------------------------------------------------- extraction
def test_extract_tar_and_carved_gzip_tar(tmp_path):
    r = mkroot(tmp_path, {'etc/hello.txt': 'hi'})
    tgz = tmp_path / 'a.tar.gz'
    with tarfile.open(tgz, 'w:gz') as t: t.add(r, arcname='.')
    assert extract.unpack(tgz, tmp_path / 'o1')['status'] == 'extracted' and (tmp_path / 'o1/etc/hello.txt').exists()
    bin_ = tmp_path / 'fw.bin'; bin_.write_bytes(b'HDR!' * 16 + tgz.read_bytes())          # vendor header + gzip(tar)
    rec = extract.unpack(bin_, tmp_path / 'o2')
    assert rec['status'] == 'extracted' and any('carved gzip at offset 64' in s for s in rec['steps']) and (tmp_path / 'o2/etc/hello.txt').exists()


def test_extract_refuses_path_traversal(tmp_path):
    t = tmp_path / 'evil.tar'
    with tarfile.open(t, 'w') as tf:
        ti = tarfile.TarInfo('../../escape.txt'); ti.size = 1; tf.addfile(ti, io.BytesIO(b'x'))
    with pytest.raises(ValueError): extract.unpack(t, tmp_path / 'o')


def test_extract_encrypted_is_unverifiable_not_guessed(tmp_path):
    p = tmp_path / 'enc.bin'; p.write_bytes(os.urandom(1 << 16))
    rec = extract.unpack(p, tmp_path / 'o')
    assert rec['status'] == 'unverifiable' and rec['entropy'] > 7.5


@pytest.mark.skipif(not __import__('shutil').which('mksquashfs'), reason='mksquashfs not installed')
def test_extract_squashfs_behind_header(tmp_path):
    r = mkroot(tmp_path, {'usr/bin/x': 'y'}); sq = tmp_path / 'r.sq'
    sp.run(['mksquashfs', str(r), str(sq), '-noappend', '-quiet'], check=True)
    fw = tmp_path / 'fw.bin'; fw.write_bytes(b'\0' * 128 + sq.read_bytes())
    rec = extract.unpack(fw, tmp_path / 'o'); assert rec['status'] == 'extracted' and (tmp_path / 'o/usr/bin/x').exists()


# ---------------------------------------------------------------- evidence rules
def test_license_detection_and_unknown():
    assert evidence.detect_license('Eclipse Public License - v 2.0 ... Eclipse Distribution License - v 1.0') == 'EPL-2.0 OR BSD-3-Clause'
    assert evidence.detect_license('some proprietary terms') is None            # unknown -> not guessed


def test_vuln_ranges_and_backports():
    assert vuln.upstream('1:3.0.13-0ubuntu3.16') == '3.0.13'
    m = vuln.match('libssl3t64', '3.0.13-0ubuntu3.16', 'openssl', changelog_cves=['CVE-2024-2511'])
    st = {a['id']: s for s, a in m}
    assert st['CVE-2024-2511'] == 'patched_by_distributor' and st['CVE-2024-5535'] == 'vulnerable'
    assert 'CVE-2025-9232' not in st                                            # introduced in 3.0.16: 3.0.13 not affected
    assert vuln.match('mosquitto', '2.0.21') == [] and len(vuln.match('mosquitto', '2.0.20')) == 2


def test_taxonomy_covers_track2_classes():
    classes = {t for t, _ in TAXONOMY.values()}
    for want in ('missing software component', 'incorrect component version', 'undeclared dependency', 'vulnerable component',
                 'deprecated cryptographic primitive', 'weak key size', 'expired or self-signed certificate', 'missing AI model metadata',
                 'inconsistent AI model/runtime dependency', 'unverifiable provenance claim', 'wrong or missing license information'):
        assert want in classes, want


# ---------------------------------------------------------------- SBOM
def ev_fixture():
    return {'components': {'mosquitto': {'name': 'mosquitto', 'version': '2.0.20', 'license': 'EPL-2.0 OR BSD-3-Clause', 'files': [{'path': 'usr/sbin/mosquitto', 'sha256': 'aa' * 32, 'stripped': False}], 'evidence': ['classifier']},
                           'libssl3t64': {'name': 'libssl3t64', 'version': '3.0.13-0ubuntu3.16', 'source': 'openssl', 'license': 'Apache-2.0', 'files': [], 'evidence': ['dpkg'], 'changelog_cves': []},
                           'libmosquitto': {'name': 'libmosquitto', 'version': None, 'license': 'EPL-2.0', 'files': [], 'evidence': ['classifier']}},
            'edges': [('mosquitto', 'libssl3t64')], 'unowned_elf': [{'path': 'usr/sbin/vendor_agent', 'sha256': 'bb' * 32, 'stripped': True}],
            'certs': [], 'keys': [], 'models': [], 'runtimes': {}}


def sbom_doc(comps, deps):
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'components': comps, 'dependencies': [{'ref': k, 'dependsOn': v} for k, v in deps.items()]}


def codes(fs, status='CONFIRMED'): return sorted((f['code'], f['subject']) for f in fs if f['status'] == status)


def test_sbom_findings():
    d = sbom_doc([{'type': 'application', 'bom-ref': 'm', 'name': 'mosquitto', 'version': '2.0.18', 'licenses': [{'expression': 'MIT'}], 'hashes': [{'alg': 'SHA-256', 'content': 'cc' * 32}]},
                  {'type': 'library', 'bom-ref': 'l', 'name': 'libmosquitto', 'version': '2.0.20', 'licenses': [{'expression': 'EPL-2.0'}]},
                  {'type': 'library', 'bom-ref': 'z', 'name': 'zlib', 'version': '1.3', 'licenses': [{'expression': 'Zlib'}]}], {'m': []})
    f = sbom.verify(d, ev_fixture())
    c = codes(f)
    assert ('INCORRECT_VERSION', 'mosquitto') in c and ('LICENSE_MISMATCH', 'mosquitto') in c and ('PROVENANCE_HASH_MISMATCH', 'mosquitto') in c
    assert ('MISSING_COMPONENT', 'libssl3t64') in c
    assert ('VULNERABLE_COMPONENT', 'mosquitto') in c                           # 2.0.20 observed (not the declared 2.0.18)
    u = codes(f, 'UNVERIFIED')
    assert ('VERSION_UNVERIFIABLE', 'libmosquitto') in u and ('NOT_FOUND_IN_IMAGE', 'zlib') in u and ('UNIDENTIFIED_BINARY', 'usr/sbin/vendor_agent') in u
    assert not any(x[0] == 'UNDECLARED_DEPENDENCY' for x in c)                  # libssl not declared -> edge not judged


def test_sbom_undeclared_dependency_and_patched_cves():
    ev = ev_fixture(); ev['components']['libssl3t64']['changelog_cves'] = ['CVE-2024-2511']
    d = sbom_doc([{'type': 'application', 'bom-ref': 'm', 'name': 'mosquitto', 'version': '2.0.20', 'licenses': [{'expression': 'EPL-2.0'}]},
                  {'type': 'library', 'bom-ref': 's', 'name': 'openssl', 'version': '3.0.13-0ubuntu3.16', 'licenses': [{'expression': 'Apache-2.0'}]}], {'m': [], 's': []})
    f = sbom.verify(d, ev)
    assert ('UNDECLARED_DEPENDENCY', 'mosquitto -> libssl3t64') in codes(f)
    assert any(x['code'] == 'PATCHED_BY_DISTRIBUTOR' and 'CVE-2024-2511' in x['detail'] for x in f)


# ---------------------------------------------------------------- AI-BOM
def test_aibom_findings():
    ev = {'models': [{'path': 'opt/m/a.onnx', 'format': 'onnx', 'sha256': 'aa' * 32, 'size': 10}, {'path': 'opt/m/b.onnx', 'format': 'onnx', 'sha256': 'bb' * 32, 'size': 10}],
          'runtimes': {'onnxruntime': {'version': '1.29.0', 'path': 'x'}}}
    d = {'bomFormat': 'CycloneDX', 'specVersion': '1.6',
         'components': [{'type': 'machine-learning-model', 'bom-ref': 'ma', 'name': 'a', 'version': '1', 'hashes': [{'alg': 'SHA-256', 'content': 'aa' * 32}]},
                        {'type': 'framework', 'bom-ref': 'tfl', 'name': 'tensorflow-lite', 'version': '2.14'}],
         'dependencies': [{'ref': 'ma', 'dependsOn': ['tfl']}]}
    f = aibom.verify(d, ev); c = codes(f)
    assert ('UNDECLARED_MODEL', 'opt/m/b.onnx') in c and ('INCONSISTENT_RUNTIME', 'a') in c and ('MISSING_MODEL_METADATA', 'a') in c


# ---------------------------------------------------------------- certificates
def _cert(tmp, cn, days_from, days_to, bits=2048, issuer_key=None, issuer_name=None, ca=False):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    k = rsa.generate_private_key(public_exponent=65537, key_size=bits); name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer_name or name).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(NOW + dt.timedelta(days=days_from)).not_valid_after(NOW + dt.timedelta(days=days_to)))
    if ca: b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    c = b.sign(issuer_key or k, hashes.SHA256())
    return c.public_bytes(serialization.Encoding.PEM), k, name


def test_certificate_checks(tmp_path):
    exp, _, _ = _cert(tmp_path, 'old', -800, -1, bits=1024)
    capem, cak, can = _cert(tmp_path, 'Root CA', -10, 3000, ca=True)
    leaf, _, _ = _cert(tmp_path, 'leaf', -1, 300, issuer_key=cak, issuer_name=can)
    r = mkroot(tmp_path, {'etc/old.crt': exp, 'etc/ssl/ca.crt': capem, 'etc/leaf.crt': leaf, 'etc/leaf.key': '-----BEGIN PRIVATE KEY-----\nx\n'})
    ev = {'certs': [{'path': 'etc/old.crt'}, {'path': 'etc/ssl/ca.crt'}, {'path': 'etc/leaf.crt'}], 'keys': [{'path': 'etc/leaf.key', 'encrypted': False}]}
    f, seen = certs.verify(ev, r, now=NOW); c = codes(f)
    assert ('CERT_EXPIRED', 'etc/old.crt') in c and ('CERT_SELF_SIGNED', 'etc/old.crt') in c and ('WEAK_KEY', 'etc/old.crt') in c
    assert not any(s == 'etc/ssl/ca.crt' or s == 'etc/leaf.crt' for _, s in c if _ != 'PRIVATE_KEY_IN_IMAGE')   # CA file and valid leaf: no flags
    assert ('PRIVATE_KEY_IN_IMAGE', 'etc/leaf.key') in c
    claim = {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'components': [
        {'type': 'cryptographic-asset', 'name': 'leaf cert', 'properties': [{'name': 'bomcheck:path', 'value': 'etc/leaf.crt'}],
         'cryptoProperties': {'assetType': 'certificate', 'certificateProperties': {'notValidAfter': '2035-01-01T00:00:00Z'}}}]}
    f2, _ = certs.verify(ev, r, claim, now=NOW); c2 = codes(f2)
    assert ('CERT_CLAIM_MISMATCH', 'leaf cert') in c2 and ('CERT_UNDECLARED', 'etc/old.crt') in c2


def test_examples_are_valid_cyclonedx():
    from cryptoclaim import cbom as cc
    ex = ROOT / 'examples/edge-gateway'
    docs = sorted(ex.glob('*/[sac]*bom.json'))
    if not docs: pytest.skip('example BOMs not generated')
    for p in docs: assert cc.validate(json.loads(p.read_text())) is None, p
