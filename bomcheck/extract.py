"""Firmware unpacking and artifact extraction for standard, unencrypted formats.

Supported: directory, tar (gz/bz2/xz), zip, cpio (newc), SquashFS (via unsquashfs), and raw
images that embed one of these at an offset (vendor header + SquashFS/gzip/tar), found by
magic-number carving. Encrypted or unknown images are reported, never guessed.
"""
import gzip, hashlib, io, math, os, pathlib, shutil, subprocess as sp, tarfile, zipfile

MAGICS = [(b'hsqs', 'squashfs'), (b'sqsh', 'squashfs'), (b'\x1f\x8b\x08', 'gzip'), (b'070701', 'cpio'),
          (b'PK\x03\x04', 'zip'), (b'\xfd7zXZ\x00', 'xz')]


def entropy(b):
    if not b: return 0.0
    c = [0] * 256
    for x in b: c[x] += 1
    return -sum(n / len(b) * math.log2(n / len(b)) for n in c if n)


def _safe_tar(tf, dest):
    for m in tf.getmembers():
        p = (dest / m.name).resolve()
        if not str(p).startswith(str(dest.resolve())): raise ValueError(f'unsafe path in archive: {m.name}')
        if m.isdev(): continue
    tf.extractall(dest, filter='data') if hasattr(tarfile, 'data_filter') else tf.extractall(dest)


def _cpio(data, dest):
    off = 0
    while off + 110 <= len(data):
        h = data[off:off + 110]
        if h[:6] != b'070701': break
        f = lambda i: int(h[6 + 8 * i:14 + 8 * i], 16)
        mode, filesize, namesize = f(1), f(6), f(11)
        name = data[off + 110:off + 110 + namesize - 1].decode(errors='replace')
        p = off + 110 + namesize; p += (-p) % 4
        body = data[p:p + filesize]; off = p + filesize; off += (-off) % 4
        if name == 'TRAILER!!!': break
        tgt = (dest / name.lstrip('/')).resolve()
        if not str(tgt).startswith(str(dest.resolve())): raise ValueError(f'unsafe path in cpio: {name}')
        if mode & 0o170000 == 0o040000: tgt.mkdir(parents=True, exist_ok=True)
        elif mode & 0o170000 == 0o100000:
            tgt.parent.mkdir(parents=True, exist_ok=True); tgt.write_bytes(body); os.chmod(tgt, mode & 0o777)
        elif mode & 0o170000 == 0o120000:
            tgt.parent.mkdir(parents=True, exist_ok=True)
            if not tgt.exists(): os.symlink(body.decode(), tgt)


def unpack(image, dest, depth=0):
    """Extract `image` into `dest`. Returns a record of steps, warnings and status."""
    image, dest = pathlib.Path(image), pathlib.Path(dest); dest.mkdir(parents=True, exist_ok=True)
    rec = {'image': str(image), 'steps': [], 'warnings': [], 'status': 'extracted'}
    if image.is_dir():
        shutil.copytree(image, dest, symlinks=True, dirs_exist_ok=True); rec['steps'].append('directory'); return rec
    data = image.read_bytes(); rec['sha256'] = hashlib.sha256(data).hexdigest(); rec['size'] = len(data)
    head = data[:262]
    try:
        if tarfile.is_tarfile(image):
            with tarfile.open(image) as tf: _safe_tar(tf, dest)
            rec['steps'].append('tar'); return rec
        if zipfile.is_zipfile(image):
            with zipfile.ZipFile(image) as z:
                for n in z.namelist():
                    if not str((dest / n).resolve()).startswith(str(dest.resolve())): raise ValueError(f'unsafe path in zip: {n}')
                z.extractall(dest)
            rec['steps'].append('zip'); return rec
    except (tarfile.TarError, zipfile.BadZipFile) as e:
        rec['warnings'].append(f'archive error: {e}')
    for off in sorted({i for m, _ in MAGICS for i in _find_all(data, m)}):
        kind = next(k for m, k in MAGICS if data.startswith(m, off))
        if off: rec['steps'].append(f'carved {kind} at offset {off}')
        part = data[off:]
        if kind == 'squashfs':
            if not shutil.which('unsquashfs'): rec['warnings'].append('unsquashfs not installed'); continue
            tmp = dest.parent / (dest.name + '.squashfs'); tmp.write_bytes(part)
            r = sp.run(['unsquashfs', '-f', '-no-xattrs', '-d', str(dest), str(tmp)], capture_output=True, text=True); tmp.unlink()
            if r.returncode == 0: rec['steps'].append('squashfs'); return rec
            rec['warnings'].append('unsquashfs failed: ' + r.stderr.strip()[-200:])
        elif kind == 'gzip':
            try:
                inner = gzip.decompress(part) if off == 0 else gzip.GzipFile(fileobj=io.BytesIO(part)).read()
            except Exception:          # a magic number inside random/encrypted data is not a stream
                continue
            t = dest.parent / (dest.name + '.inner'); t.write_bytes(inner); rec['steps'].append('gzip')
            sub = unpack(t, dest, depth + 1); t.unlink(); rec['steps'] += sub['steps']; rec['warnings'] += sub['warnings']
            rec['status'] = sub['status']; return rec
        elif kind == 'cpio':
            try:
                _cpio(part, dest); rec['steps'].append('cpio'); return rec
            except Exception:
                continue
    # nothing recognised: say why we cannot look inside
    e = entropy(data[:1 << 20])
    rec['status'] = 'unverifiable'
    rec['warnings'].append(f'no supported container found; entropy {e:.2f} bits/byte'
                           + (' (consistent with encryption or compression; encrypted firmware cannot be analysed)' if e > 7.5 else ''))
    rec['entropy'] = round(e, 3)
    return rec


def _find_all(data, m, limit=64):
    out, i = [], data.find(m)
    while i != -1 and len(out) < limit:
        out.append(i); i = data.find(m, i + 1)
    return out
