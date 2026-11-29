"""Conservative evidence reconciliation for the lab's fixed TLS universe.
Evidence is trusted local input, not remote attestation. No deployment or safety certification."""
import argparse,json,pathlib,hashlib
from run import SUITES
IDS={'0x1301':SUITES[0],'0x1302':SUITES[1],'0x1303':SUITES[2]}
def normalize(c):
 if not isinstance(c,dict):raise ValueError('invalid cipher suite')
 n=c.get('name'); ids=c.get('identifiers',[])
 if not isinstance(ids,list) or any(not isinstance(x,str) for x in ids):raise ValueError('invalid identifiers')
 known={IDS[x.lower()] for x in ids if x.lower() in IDS}
 if n in SUITES:known.add(n)
 if len(known)>1 or (known and n and n not in known):raise ValueError('conflicting cipher identifiers')
 if known:return next(iter(known))
 if isinstance(n,str) and n:return n
 raise ValueError('unresolved suite identity')
def seven_regions(d,s,r):
 groups={}
 for a in sorted(d|s|r):
  k=f'{int(a in d)}{int(a in s)}{int(a in r)}';groups.setdefault(k,[]).append(a)
 return {k:groups.get(k,[]) for k in ('111','101','110','100','011','001','010')}
def reconcile(bom,records,profile,client):
 if bom.get('bomFormat')!='CycloneDX' or bom.get('specVersion')!='1.6':raise ValueError('expected CycloneDX 1.6')
 comps=[c for c in bom.get('components',[]) if c.get('type')=='cryptographic-asset' and c.get('cryptoProperties',{}).get('assetType')=='protocol' and c['cryptoProperties'].get('protocolProperties',{}).get('type')=='tls' and c['cryptoProperties']['protocolProperties'].get('version')=='1.3']
 if len(comps)!=1:raise ValueError('one TLS1.3 component required')
 entries=comps[0]['cryptoProperties']['protocolProperties'].get('cipherSuites',[]);names=[normalize(x) for x in entries];d=set(names)
 if len(names)!=len(d):raise ValueError('duplicate normalized declaration')
 rec=[x for x in records if x.get('profile')==profile and x.get('client')==client];
 if not rec:raise ValueError('no selected evidence')
 hashes={x.get('config_sha256') for x in rec};
 if len(hashes)!=1 or not next(iter(hashes)):raise ValueError('mixed or missing configuration identity')
 obs=set();reject=set()
 for x in rec:
  o=x.get('offer');n=x.get('negotiated');rc=x.get('returncode');rejection=x.get('explicit_rejection') is True
  if rc==0 and n in SUITES and o in ('default',n) and not rejection:obs.add(n)
  elif rc!=0 and o in SUITES and rejection and n is None:reject.add(o)
 conflict=obs&reject;obs-=conflict;reject-=conflict
 return {'scope':{'profile':profile,'client':client,'config_sha256':next(iter(hashes)),'candidate_suites':SUITES,'evidence_trust':'local trusted; not authenticated','schema_validation':'scoped parser only'},'runtime_supported':sorted(d&obs),'runtime_undeclared':sorted(obs-d),'rejected_under_test_conditions':sorted(d&reject),'unknown':sorted(d-obs-reject-conflict),'conflict':sorted(conflict),'outside_candidate_universe':sorted(d-set(SUITES)),'coverage':{'conclusive':len(obs|reject),'candidates':len(SUITES)},'manual_review':['certificate trust and endpoint identity','CBOM scope and completeness','unsupported cryptoProperties and algorithm references','no global claim of absence from negative negotiation']}
def nonce_report(row):
 warnings=row['coverage_warnings'];n=row['observed_events'];return {'scope':'single process; completed explicit AES-128-GCM ex2 calls; 96-bit IV','status':'repetition_observed' if n else ('inconclusive' if warnings or not row['observed_ops'] else 'no_repetition_observed'),'events':n,'observed_operations':row['observed_ops'],'coverage_warnings':warnings,'assurance':'finite observation, not proof of safety'}
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('bom',type=pathlib.Path);p.add_argument('evidence',type=pathlib.Path);p.add_argument('--profile',required=True);p.add_argument('--client',choices=['openssl','curl'],required=True);a=p.parse_args();o=reconcile(json.loads(a.bom.read_text()),json.loads(a.evidence.read_text()),a.profile,a.client);o['input_sha256']={str(x.name):hashlib.sha256(x.read_bytes()).hexdigest() for x in [a.bom,a.evidence]};print(json.dumps(o,indent=2))
