#!/usr/bin/env python3
"""Real Nginx loopback HTTPS; two clients with same OpenSSL backend. No external targets."""
import json, pathlib, tempfile, subprocess as sp, socket, time, re, hashlib, os
from run import SUITES, cbom, save, audit
OUT=pathlib.Path(__file__).parent/'results'
# Freeze before probes. Independent of observed outcomes; exhaustive subset CBOM mutations.
PROFILES={'N1':[SUITES[0]],'N2':[SUITES[1]],'N3':[SUITES[2]],'N4':[SUITES[0],SUITES[2]],'N5':SUITES}
def cmd(args,**kw):return sp.run(args,capture_output=True,text=True,timeout=8,**kw)
def main():
 save('nginx_design.json',PROFILES); records=[]; mutations=[]; negatives=[]; versions={x:cmd(a).stdout+cmd(a).stderr for x,a in [('nginx',['nginx','-V']),('curl',['curl','-V']),('openssl',['openssl','version'])]}
 with tempfile.TemporaryDirectory() as tmp:
  p=pathlib.Path(tmp); cert=p/'cert.pem'; key=p/'key.pem'; cfg=p/'nginx.conf'
  cmd(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',str(key),'-out',str(cert)]).check_returncode()
  for name,allowed in PROFILES.items():
   with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
   config=f'''worker_processes 1;\npid {p}/nginx.pid;\nerror_log {p}/error.log notice;\nevents {{ worker_connections 32; }}\nhttp {{ access_log off; client_body_temp_path {p}/body; proxy_temp_path {p}/proxy; fastcgi_temp_path {p}/fastcgi; uwsgi_temp_path {p}/uwsgi; scgi_temp_path {p}/scgi; server {{ listen 127.0.0.1:{port} ssl; server_name localhost; ssl_certificate {cert}; ssl_certificate_key {key}; ssl_protocols TLSv1.3; ssl_conf_command Ciphersuites {':'.join(allowed)}; location / {{ return 200 'cryptoclaim'; }} }} }}\n'''
   cfg.write_text(config); args=['nginx','-p',str(p),' -c'.strip(),str(cfg)]; test=cmd(args+['-t']);test.check_returncode(); proc=sp.Popen(args+['-g','daemon off; master_process off;'],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
   try:
    time.sleep(.15)
    assert proc.poll() is None
    for client in ['openssl','curl']:
     for offer in [None]+SUITES:
      if client=='openssl':
       a=['openssl','s_client','-connect',f'127.0.0.1:{port}','-tls1_3','-brief','-verify_return_error','-verify_hostname','localhost','-CAfile',str(cert)];a+=['-ciphersuites',offer] if offer else [];r=cmd(a,input='');raw=r.stdout+r.stderr;m=re.search(r'Ciphersuite:\s*(\S+)',raw); observed=m.group(1) if r.returncode==0 and m and 'Verification: OK' in raw and 'Protocol version: TLSv1.3' in raw else None
      else:
       a=['curl','--noproxy','*','--cacert',str(cert),'--resolve',f'localhost:{port}:127.0.0.1','--tlsv1.3','--tls-max','1.3','-sv',f'https://localhost:{port}/'];a+=['--tls13-ciphers',offer] if offer else [];r=cmd(a);raw=r.stdout+r.stderr;m=re.search(r'SSL connection using TLSv1.3 / (\S+)',raw);observed=m.group(1) if r.returncode==0 and m and 'cryptoclaim' in r.stdout and 'certificate verify ok' in raw.lower() else None
      rejection=bool(offer and r.returncode!=0 and re.search(r'alert handshake failure|alert number 40',raw,re.I));records.append({'profile':name,'client':client,'offer':offer or 'default','negotiated':observed,'explicit_rejection':rejection,'returncode':r.returncode,'raw':raw,'config_sha256':hashlib.sha256(config.encode()).hexdigest()})
    # certificate hostname mismatch and untrusted certificate must not count as rejection or success
    for kind,opts in [('hostname_mismatch',['-verify_hostname','not-localhost','-CAfile',str(cert)]),('untrusted', ['-verify_hostname','localhost','-no-CAfile','-no-CApath','-no-CAstore'])]:
     r=cmd(['openssl','s_client','-connect',f'127.0.0.1:{port}','-tls1_3','-brief','-verify_return_error']+opts,input='');negatives.append({'profile':name,'kind':kind,'returncode':r.returncode,'raw':r.stdout+r.stderr,'inconclusive':r.returncode!=0 and 'Verification: OK' not in r.stderr})
    for mask in range(8):
     d={s for i,s in enumerate(SUITES) if mask>>i&1}; row={'profile':name,'mask':mask,'truth_missing':sorted(set(allowed)-d),'truth_extra':sorted(d-set(allowed)),'cbom':cbom(d)}
     for client in ['openssl','curl']:
      rec=[r for r in records if r['profile']==name and r['client']==client];obs={r['negotiated'] for r in rec if r['offer']!='default' and r['negotiated']==r['offer']};rej={r['offer'] for r in rec if r['explicit_rejection']};default={r['negotiated'] for r in rec if r['offer']=='default' and r['negotiated']};row[client]=audit(row['cbom'],obs,rej);row[client+'_default']=audit(row['cbom'],default,set())
     row['configuration']=audit(row['cbom'],set(allowed),set(SUITES)-set(allowed));mutations.append(row)
   finally:proc.terminate();proc.wait(timeout=5)
 save('nginx_probes.json',records);save('nginx_negative_controls.json',negatives);save('nginx_mutations.json',mutations)
 metrics={}
 for method in ['openssl','curl','openssl_default','curl_default','configuration']:
  metrics[method]={}
  for target,field in [('missing','undeclared'),('extra','not_negotiated_in_test')]:
   tp=fp=fn=0
   for r in mutations:
    a=set(r[method][field]);b=set(r['truth_'+target]);tp+=len(a&b);fp+=len(a-b);fn+=len(b-a)
   metrics[method][target]={'tp':tp,'fp':fp,'fn':fn,'recall':tp/(tp+fn) if tp+fn else None}
 summary={'profiles':len(PROFILES),'probes':len(records),'mutations':len(mutations),'incorrect':sum(bool(r['truth_missing'] or r['truth_extra']) for r in mutations),'negative_controls':len(negatives),'negative_inconclusive':sum(r['inconclusive'] for r in negatives),'metrics':metrics,'versions':versions};save('nginx_summary.json',summary);print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
