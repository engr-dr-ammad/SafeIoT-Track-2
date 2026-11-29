"""bomcheck CLI.

  python3 -m bomcheck verify --image fw.bin [--sbom S.json] [--cbom C.json] [--aibom A.json]
                             [--endpoint host:port --cafile ca.crt] [--live-scenario scenario.json]
                             [--device NAME] [--out DIR]
"""
import argparse, json, pathlib, shutil, sys, tempfile
from . import aibom, cdx, certs, evidence, extract, report, sbom
from .findings import F


def main(argv=None):
    ap = argparse.ArgumentParser(prog='bomcheck'); sub = ap.add_subparsers(dest='cmd', required=True)
    v = sub.add_parser('verify')
    v.add_argument('--image', required=True); v.add_argument('--sbom'); v.add_argument('--cbom'); v.add_argument('--aibom')
    v.add_argument('--endpoint'); v.add_argument('--cafile'); v.add_argument('--live-scenario'); v.add_argument('--device', default='device')
    v.add_argument('--out', default='bomcheck-out'); v.add_argument('--now', help='ISO time for certificate checks (reproducibility)')
    a = ap.parse_args(argv)
    out = pathlib.Path(a.out); out.mkdir(parents=True, exist_ok=True)
    rep = run(a.image, a.sbom, a.cbom, a.aibom, a.endpoint, a.cafile, a.live_scenario, a.device, out, a.now)
    (out / 'report.json').write_text(json.dumps(rep, indent=1, default=str)); (out / 'report.md').write_text(report.markdown(rep))
    c = sum(1 for f in rep['findings'] if f['status'] == 'CONFIRMED'); u = sum(1 for f in rep['findings'] if f['status'] == 'UNVERIFIED')
    print(f"{a.device}: {c} confirmed, {u} unverified findings -> {out / 'report.md'}")


def run(image, sbom_p=None, cbom_p=None, aibom_p=None, endpoint=None, cafile=None, live=None, device='device', out=None, now=None):
    import datetime as dt
    now_dt = dt.datetime.fromisoformat(now) if now else None
    root = pathlib.Path(tempfile.mkdtemp(prefix='bomcheck-root-'))
    ex = extract.unpack(image, root); findings, extra = [], {}
    if ex['status'] != 'extracted':
        findings.append(F('IMAGE_UNVERIFIABLE', str(image), 'UNVERIFIED', 'high', None, None, ex['warnings'],
                          'no artifact evidence can be extracted; every BOM claim stays unverified'))
        ev = {'components': {}, 'edges': [], 'certs': [], 'keys': [], 'models': [], 'runtimes': {}, 'notes': []}
    else:
        ev = evidence.collect(root)
    cdoc = cdx.load(cbom_p) if cbom_p else None
    if sbom_p and ex['status'] == 'extracted': findings += sbom.verify(cdx.load(sbom_p), ev)
    if aibom_p and ex['status'] == 'extracted': findings += aibom.verify(cdx.load(aibom_p), ev)
    if ex['status'] == 'extracted' or endpoint:
        cf, seen = certs.verify(ev, root, cdoc, endpoint, cafile, now_dt); findings += cf; extra['certificates'] = seen
    if live and cbom_p:
        from . import cbom_live
        lf, lx = cbom_live.run(json.load(open(live)), cdoc, (out or pathlib.Path('.')) / 'live'); findings += lf
        import run_e2e
        live_sha = evidence.sha256(run_e2e.BROKER); img = [f['sha256'] for f in ev['components'].get('mosquitto', {}).get('files', [])]
        extra['cryptoclaim'] = {'monitor_status': lx.get('monitor_status'), 'probes': lx.get('probes'), 'counts': (lx.get('report') or {}).get('counts'),
                                'live_broker_sha256': live_sha, 'same_binary_as_image': (live_sha in img) if img else None}
        if img and live_sha not in img:
            findings.append(F('CBOM_UNVERIFIED', 'live run', 'UNVERIFIED', 'medium', None, 'live broker binary differs from the image binary', [str(run_e2e.BROKER)],
                              'live CBOM evidence does not describe the shipped binary'))
    extra['evidence'] = {'components': {k: {kk: vv for kk, vv in c.items() if kk not in ('changelog_cves',)} for k, c in ev['components'].items()},
                         'edges': ev['edges'], 'models': ev['models'], 'runtimes': ev['runtimes'], 'notes': ev['notes']}
    shutil.rmtree(root, ignore_errors=True)
    return report.build({'device': device, 'extraction': ex, 'inputs': {'sbom': sbom_p, 'cbom': cbom_p, 'aibom': aibom_p, 'endpoint': endpoint}}, findings, extra)


if __name__ == '__main__':
    main()
