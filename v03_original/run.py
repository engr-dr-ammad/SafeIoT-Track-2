#!/usr/bin/env python3
"""Reproduce scoped lab experiments. Only invokes trusted local binaries on loopback."""
import collections,csv,hashlib,json,os,pathlib,re,socket,subprocess,tempfile,time,platform
ROOT=pathlib.Path(__file__).resolve().parent
SRC=ROOT/'src'; OUT=ROOT/'results'; OUT.mkdir(exist_ok=True)
SUITES=['TLS_AES_128_GCM_SHA256','TLS_AES_256_GCM_SHA384','TLS_CHACHA20_POLY1305_SHA256']
def run(args,**kw):return subprocess.run(args,text=True,capture_output=True,timeout=12,**kw)
def checked(args,**kw):
 p=run(args,**kw);p.check_returncode();return p.stdout

def save(name,x): (OUT/name).write_text(json.dumps(x,indent=2)+'\n')
def cbom(suites):
 return {'bomFormat':'CycloneDX','specVersion':'1.6','version':1,'components':[{'type':'cryptographic-asset','name':'TLS 1.3','bom-ref':'tls-1.3','cryptoProperties':{'assetType':'protocol','protocolProperties':{'type':'tls','version':'1.3','cipherSuites':[{'name':s} for s in sorted(suites)]}}}]}
def declared(doc):
 return {s['name'] for c in doc['components'] if c['type']=='cryptographic-asset' and c['cryptoProperties']['assetType']=='protocol' for s in c['cryptoProperties']['protocolProperties']['cipherSuites']}
def audit(doc,observed,rejected):
 d=declared(doc);return {'supported':sorted(d&observed),'undeclared':sorted(observed-d),'not_negotiated_in_test':sorted(d&rejected),'unverified':sorted(d-observed-rejected)}

def main():
 fixtures=json.loads((SRC/'fixtures.json').read_text());profiles=json.loads((SRC/'tls_profiles.json').read_text()); nonce=[];tls=[];mut=[]
 with tempfile.TemporaryDirectory() as tmp:
  t=pathlib.Path(tmp); exe=t/'workload'; so=t/'monitor.so'
  checked(['gcc','-O2',str(SRC/'workload.c'),'-o',str(exe),'-lcrypto']);checked(['gcc','-O2','-shared','-fPIC',str(SRC/'monitor.c'),'-o',str(so),'-ldl','-lcrypto'])
  binary_sha=hashlib.sha256(exe.read_bytes()).hexdigest(); symbols=checked(['nm','-D',str(exe)]);(OUT/'native_symbols.txt').write_text(symbols)
  env=dict(os.environ,LD_PRELOAD=str(so))
  for f in fixtures:
   data=''.join(' '.join(map(str,x))+'\n' for x in f['ops']); a=run([str(exe)],input=data); b=run([str(exe)],input=data,env=env);a.check_returncode();b.check_returncode()
   tokens=re.findall(r'^CV_GCM_COMPLETE ([0-9a-f]{64})$',b.stderr,re.M); repeats=len(tokens)-len(set(tokens))
   nonce.append({'id':f['id'],'expected_repeat':f['expected_repeat'],'observed_repeat':repeats,'expected_ops':len(f['ops']),'observed_ops':len(tokens),'same_stdout':a.stdout==b.stdout,'coverage_errors':[x for x in b.stderr.splitlines() if not x.startswith('CV_GCM_COMPLETE ')],'raw_monitor_log':b.stderr,'binary_sha256':binary_sha})
  cert=t/'cert.pem';key=t/'key.pem';checked(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',str(key),'-out',str(cert)])
  (OUT/'lab_public_certificate.pem').write_bytes(cert.read_bytes())
  for name,allowed in profiles.items():
   with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
   server=subprocess.Popen(['openssl','s_server','-accept',f'127.0.0.1:{port}','-cert',str(cert),'-key',str(key),'-tls1_3','-ciphersuites',':'.join(allowed),'-www'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
   try:
    time.sleep(.2); observed=set();rejected=set(); default=set()
    for offer in [None]+SUITES:
     cmd=['openssl','s_client','-connect',f'127.0.0.1:{port}','-tls1_3','-brief','-verify_return_error','-verify_hostname','localhost','-CAfile',str(cert)]
     if offer:cmd+=['-ciphersuites',offer]
     p=run(cmd,input='');raw=p.stdout+p.stderr; match=re.search(r'Ciphersuite:\s*(\S+)',raw)
     success=p.returncode==0 and match and 'Verification: OK' in raw and 'Protocol version: TLSv1.3' in raw
     negotiated=match.group(1) if success else None
     explicit_rejection=bool(offer and not success and re.search(r'alert handshake failure',raw,re.I))
     if offer and success and negotiated==offer:observed.add(offer)
     elif explicit_rejection:rejected.add(offer)
     elif not offer and success:default.add(negotiated)
     tls.append({'profile':name,'offer':offer or 'default','negotiated':negotiated,'explicit_rejection':explicit_rejection,'returncode':p.returncode,'raw':raw})
    truth=set(allowed)
    # all eight subsets of the fixed three-suite universe, selected without using trace output
    for mask in range(8):
     d={s for i,s in enumerate(SUITES) if mask>>i&1};doc=cbom(d);f=OUT/'cboms';f.mkdir(exist_ok=True);(f/f'{name}-{mask}.json').write_text(json.dumps(doc,indent=2)+'\n')
     report=audit(doc,observed,rejected);single=audit(doc,default,set())
     mut.append({'profile':name,'mask':mask,'declared':sorted(d),'truth_enabled':sorted(truth),'truth_undeclared':sorted(truth-d),'truth_extra':sorted(d-truth),'default_report':single,'targeted_report':report,'config_report':audit(doc,truth,set(SUITES)-truth)})
   finally:server.terminate();server.wait(timeout=5)
 save('nonce.json',nonce);save('tls_probes.json',tls);save('mutations.json',mut)
 summary={'nonce_workloads':len(nonce),'nonce_operations':sum(x['observed_ops'] for x in nonce),'nonce_expected_events':sum(x['expected_repeat'] for x in nonce),'nonce_observed_events':sum(x['observed_repeat'] for x in nonce),'nonce_exact_workloads':sum(x['expected_repeat']==x['observed_repeat'] and x['expected_ops']==x['observed_ops'] and not x['coverage_errors'] and x['same_stdout'] for x in nonce),'tls_probes':len(tls),'targeted_success':sum(x['offer']!='default' and x['negotiated'] is not None for x in tls),'targeted_rejected':sum(x['explicit_rejection'] for x in tls),'mutations':len(mut),'incorrect_cboms':sum(bool(x['truth_undeclared'] or x['truth_extra']) for x in mut),'comparisons':{}}
 for method in ['default','targeted','config']:
  for target,field in [('missing','undeclared'),('extra','not_negotiated_in_test')]:
   tp=fp=fn=0
   for x in mut:
    pred=set(x[method+'_report'][field]);truth=set(x['truth_undeclared' if target=='missing' else 'truth_extra']);tp+=len(pred&truth);fp+=len(pred-truth);fn+=len(truth-pred)
   summary['comparisons'][method+'_'+target]={'tp':tp,'fp':fp,'fn':fn,'precision':tp/(tp+fp) if tp+fp else None,'recall':tp/(tp+fn) if tp+fn else None}
 summary['environment']={'python':platform.python_version(),'system':platform.platform(),'openssl_cli':checked(['openssl','version']).strip(),'gcc':checked(['gcc','--version']).splitlines()[0]};save('summary.json',summary);print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
