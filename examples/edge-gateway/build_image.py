#!/usr/bin/env python3
"""Build the 'edge-gateway' IoT device image used by the unified BOM verification examples.

A Debian-based MQTT edge gateway: Eclipse Mosquitto 2.0.20 (source build, as in Buildroot/Yocto
images), the distribution's OpenSSL and C libraries with their package records, ONNX Runtime with
two ONNX models (an anomaly detector and a person detector), broker certificates, and an OTA
signing certificate. Output (gitignored): build/rootfs/, build/firmware.bin (vendor header +
SquashFS), build/firmware.tar.gz, build/ground_truth.json (what was put in, by construction).

Requires: MOSQUITTO_SRC (built tree, see scripts/fetch_build_mosquitto.sh), mksquashfs,
python packages onnx and onnxruntime, cryptography.
"""
import datetime as dt, gzip, hashlib, json, os, pathlib, shutil, subprocess as sp, sys, struct
HERE = pathlib.Path(__file__).resolve().parent; ROOT = HERE.parents[1]
B = HERE / 'build'; R = B / 'rootfs'
MOSQ = pathlib.Path(os.environ.get('MOSQUITTO_SRC', ROOT / '.work/mosquitto'))
NOW = dt.datetime(2026, 11, 30, tzinfo=dt.timezone.utc)      # fixed build date: results are reproducible


def put(rel, src=None, data=None, mode=None):
    p = R / rel; p.parent.mkdir(parents=True, exist_ok=True)
    if src is not None: shutil.copy2(src, p)
    else: p.write_bytes(data if isinstance(data, bytes) else data.encode())
    if mode: os.chmod(p, mode)
    return p


def dpkg_block(name):
    blocks = pathlib.Path('/var/lib/dpkg/status').read_text().split('\n\n')
    return next(b for b in blocks if b.startswith(f'Package: {name}\n'))


def onnx_models():
    import numpy as np, onnx
    from onnx import helper, TensorProto, numpy_helper
    rng = np.random.default_rng(7)
    def mlp(name, nin, nh, nout, doc):
        W1 = numpy_helper.from_array(rng.normal(size=(nin, nh)).astype('float32'), 'W1'); b1 = numpy_helper.from_array(np.zeros(nh, 'float32'), 'b1')
        W2 = numpy_helper.from_array(rng.normal(size=(nh, nout)).astype('float32'), 'W2'); b2 = numpy_helper.from_array(np.zeros(nout, 'float32'), 'b2')
        nodes = [helper.make_node('MatMul', ['x', 'W1'], ['h0']), helper.make_node('Add', ['h0', 'b1'], ['h1']), helper.make_node('Relu', ['h1'], ['h2']),
                 helper.make_node('MatMul', ['h2', 'W2'], ['o0']), helper.make_node('Add', ['o0', 'b2'], ['o1']), helper.make_node('Sigmoid', ['o1'], ['score'])]
        g = helper.make_graph(nodes, name, [helper.make_tensor_value_info('x', TensorProto.FLOAT, [1, nin])],
                              [helper.make_tensor_value_info('score', TensorProto.FLOAT, [1, nout])], [W1, b1, W2, b2])
        m = helper.make_model(g, producer_name='edge-gateway-build', producer_version='1.0', opset_imports=[helper.make_opsetid('', 17)])
        m.ir_version = 9; m.doc_string = doc; onnx.checker.check_model(m)
        return m.SerializeToString()
    return (mlp('sensor_anomaly', 8, 16, 1, 'MQTT sensor telemetry anomaly score'),
            mlp('person_detector', 64, 32, 2, 'camera person-presence classifier'))


def weak_ota_cert():
    """Expired (2019-01-01..2024-01-01), self-signed, RSA-1024, SHA-1: a legacy OTA signing certificate."""
    import tempfile
    t = pathlib.Path(tempfile.mkdtemp())
    (t / 'index.txt').write_text(''); (t / 'serial').write_text('03\n')
    (t / 'ca.cnf').write_text(f"""[ca]\ndefault_ca = d\n[d]\ndir = {t}\ndatabase = {t}/index.txt\nserial = {t}/serial\nnew_certs_dir = {t}\n
policy = p\nunique_subject = no\n[p]\ncommonName = supplied\norganizationName = supplied\n[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nO = Example Devices Ltd\nCN = ota-signing\n""")
    run = lambda *a: sp.run(a, check=True, capture_output=True)
    run('openssl', 'req', '-new', '-newkey', 'rsa:1024', '-nodes', '-keyout', str(t / 'k.pem'), '-out', str(t / 'r.csr'), '-config', str(t / 'ca.cnf'))
    run('openssl', 'ca', '-batch', '-selfsign', '-config', str(t / 'ca.cnf'), '-keyfile', str(t / 'k.pem'), '-in', str(t / 'r.csr'), '-out', str(t / 'c.pem'),
        '-md', 'sha1', '-startdate', '20190101000000Z', '-enddate', '20240101000000Z', '-notext')
    return (t / 'c.pem').read_bytes()


def certs():
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    def name(cn): return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Example Devices Ltd'), x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    def key(bits): return rsa.generate_private_key(public_exponent=65537, key_size=bits)
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
    cak = key(2048); ca = (x509.CertificateBuilder().subject_name(name('Example Devices Root CA')).issuer_name(name('Example Devices Root CA'))
          .public_key(cak.public_key()).serial_number(1).not_valid_before(NOW - dt.timedelta(days=365)).not_valid_after(NOW + dt.timedelta(days=3650))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(cak, hashes.SHA256()))
    sk = key(2048); srv = (x509.CertificateBuilder().subject_name(name('gateway.local')).issuer_name(ca.subject).public_key(sk.public_key())
           .serial_number(2).not_valid_before(NOW - dt.timedelta(days=30)).not_valid_after(NOW + dt.timedelta(days=730))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName('gateway.local')]), critical=False).sign(cak, hashes.SHA256()))
    ota_pem = weak_ota_cert()   # SHA-1 signing is refused by the cryptography library; use the OpenSSL CLI
    ota = x509.load_pem_x509_certificate(ota_pem)
    skey = sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
    return pem(ca), pem(srv), skey, ota_pem, {'ca': ca, 'server': srv, 'ota': ota}


def main():
    if not (MOSQ / 'src/mosquitto').exists(): sys.exit(f'Mosquitto build not found at {MOSQ}; run scripts/fetch_build_mosquitto.sh')
    shutil.rmtree(B, ignore_errors=True); R.mkdir(parents=True)
    put('etc/os-release', data='NAME="Example Gateway OS"\nVERSION_ID="4.2"\nID=example-gw\nID_LIKE=debian\n')
    put('usr/sbin/mosquitto', MOSQ / 'src/mosquitto', mode=0o755)
    for c in ('mosquitto_pub', 'mosquitto_sub'): put(f'usr/bin/{c}', MOSQ / f'client/{c}', mode=0o755)
    put('usr/bin/mosquitto_passwd', MOSQ / 'apps/mosquitto_passwd/mosquitto_passwd', mode=0o755)
    put('usr/lib/libmosquitto.so.1', MOSQ / 'lib/libmosquitto.so.1', mode=0o755)
    for f in ('LICENSE.txt', 'epl-v20', 'edl-v10'): put(f'usr/share/licenses/mosquitto/{f}', MOSQ / f)
    libdir = 'usr/lib/x86_64-linux-gnu'
    for so in ('libssl.so.3', 'libcrypto.so.3', 'libc.so.6', 'libm.so.6'): put(f'{libdir}/{so}', f'/lib/x86_64-linux-gnu/{so}', mode=0o755)
    status = []
    for pkg in ('libssl3t64', 'libc6'):
        status.append(dpkg_block(pkg))
        files = [l for l in pathlib.Path(f'/var/lib/dpkg/info/{pkg}:amd64.list').read_text().splitlines()]
        put(f'var/lib/dpkg/info/{pkg}:amd64.list', data='\n'.join(files) + '\n')
        put(f'usr/share/doc/{pkg}/copyright', f'/usr/share/doc/{pkg}/copyright')
        if pathlib.Path(f'/usr/share/doc/{pkg}/changelog.Debian.gz').exists(): put(f'usr/share/doc/{pkg}/changelog.Debian.gz', f'/usr/share/doc/{pkg}/changelog.Debian.gz')
    put('var/lib/dpkg/status', data='\n\n'.join(status) + '\n')
    import onnxruntime
    ort = pathlib.Path(onnxruntime.__file__).parent
    put('opt/edge-ai/lib/libonnxruntime.so.1.29.0', ort / 'capi/libonnxruntime.so.1.29.0', mode=0o755)
    meta = next(ort.parent.glob('onnxruntime-*.dist-info'))
    put(f'opt/edge-ai/lib/python/{meta.name}/METADATA', meta / 'METADATA')
    a, p = onnx_models()
    put('opt/edge-ai/models/sensor_anomaly.onnx', data=a); put('opt/edge-ai/models/person_detector.onnx', data=p)
    put('opt/edge-ai/bin/detector.py', data='import onnxruntime as ort\nsess = ort.InferenceSession("/opt/edge-ai/models/sensor_anomaly.onnx")\n', mode=0o755)
    ca, srv, skey, ota, objs = certs()
    put('etc/mosquitto/certs/ca.crt', data=ca); put('etc/mosquitto/certs/server.crt', data=srv); put('etc/mosquitto/certs/server.key', data=skey, mode=0o600)
    put('etc/ota/ota_signing.crt', data=ota)
    put('etc/mosquitto/mosquitto.conf', data='listener 8883\ncafile /etc/mosquitto/certs/ca.crt\ncertfile /etc/mosquitto/certs/server.crt\n'
        'keyfile /etc/mosquitto/certs/server.key\ntls_version tlsv1.2\nciphers ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384\n')
    # packaging: SquashFS behind a 64-byte vendor header (as many router/gateway images do), plus a tarball
    sq = B / 'rootfs.squashfs'
    sp.run(['mksquashfs', str(R), str(sq), '-noappend', '-comp', 'gzip', '-all-root', '-mkfs-time', '0', '-quiet'], check=True)
    hdr = b'EGW1' + struct.pack('<I', 0x0402) + b'edge-gateway fw 4.2'.ljust(56, b'\0')
    (B / 'firmware.bin').write_bytes(hdr + sq.read_bytes()); sq.unlink()
    sp.run(['tar', '--sort=name', '--mtime=2026-11-30', '--owner=0', '--group=0', '-czf', str(B / 'firmware.tar.gz'), '-C', str(R), '.'], check=True)
    sha = lambda rel: hashlib.sha256((R / rel).read_bytes()).hexdigest()
    gt = {'built_at': NOW.isoformat(), 'device': 'edge-gateway',
          'components': {
              'mosquitto': {'version': '2.0.20', 'license': 'EPL-2.0 OR BSD-3-Clause', 'sha256': sha('usr/sbin/mosquitto')},
              'mosquitto-clients': {'version': '2.0.20', 'license': 'EPL-2.0 OR BSD-3-Clause'},
              'libmosquitto': {'version': '2.0.20', 'license': 'EPL-2.0 OR BSD-3-Clause'},
              'libssl3t64': {'version': dpkg_block('libssl3t64').split('Version: ')[1].split('\n')[0], 'license': 'Apache-2.0'},
              'libc6': {'version': dpkg_block('libc6').split('Version: ')[1].split('\n')[0], 'license': 'LGPL-2.1-or-later'},
              'onnxruntime': {'version': '1.29.0', 'license': 'MIT'}},
          'dependencies': {'mosquitto': ['libssl3t64', 'libc6'], 'mosquitto-clients': ['libmosquitto', 'libssl3t64', 'libc6'], 'libmosquitto': ['libssl3t64', 'libc6'],
                           'libssl3t64': ['libc6'], 'onnxruntime': ['libc6']},
          'models': {'sensor_anomaly': {'path': 'opt/edge-ai/models/sensor_anomaly.onnx', 'sha256': sha('opt/edge-ai/models/sensor_anomaly.onnx'), 'format': 'onnx', 'runtime': 'onnxruntime'},
                     'person_detector': {'path': 'opt/edge-ai/models/person_detector.onnx', 'sha256': sha('opt/edge-ai/models/person_detector.onnx'), 'format': 'onnx', 'runtime': 'onnxruntime'}},
          'certificates': {k: {'path': p_, 'sha256': objs[k].fingerprint(__import__('cryptography.hazmat.primitives.hashes', fromlist=['SHA256']).SHA256()).hex(),
                               'not_after': objs[k].not_valid_after_utc.isoformat()} for k, p_ in
                           (('ca', 'etc/mosquitto/certs/ca.crt'), ('server', 'etc/mosquitto/certs/server.crt'), ('ota', 'etc/ota/ota_signing.crt'))},
          'device_level_issues': ['mosquitto 2.0.20 is affected by fixes shipped in 2.0.21 (CVE-2023-28366 further fix; eclipse #248)',
                                  'OTA signing certificate: expired 2024-01-01, self-signed, RSA-1024, SHA-1',
                                  'unencrypted broker private key in the image']}
    (B / 'ground_truth.json').write_text(json.dumps(gt, indent=1))
    print(f"built {B / 'firmware.bin'} ({(B / 'firmware.bin').stat().st_size // 1024} KiB) and firmware.tar.gz")


if __name__ == '__main__':
    main()
