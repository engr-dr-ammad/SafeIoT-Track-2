#!/usr/bin/env python3
"""Offline reconciliation of trusted TLS evidence for one deployment profile.
Not a full CycloneDX validator or evidence authenticator."""
import argparse,json,pathlib,re
from run import SUITES

def reconcile(bom,records,profile):
 if bom.get('bomFormat')!='CycloneDX' or bom.get('specVersion')!='1.6':raise ValueError('Expected CycloneDX 1.6')
 components=[c for c in bom.get('components',[]) if c.get('type')=='cryptographic-asset' and c.get('cryptoProperties',{}).get('assetType')=='protocol' and c['cryptoProperties'].get('protocolProperties',{}).get('type')=='tls' and c['cryptoProperties']['protocolProperties'].get('version')=='1.3']
 if len(components)!=1:raise ValueError('Expected one TLS 1.3 protocol component for one profile')
 entries=components[0]['cryptoProperties']['protocolProperties'].get('cipherSuites',[])
 d={x['name'] for x in entries if isinstance(x.get('name'),str) and x['name']}
 if len(d)!=len(entries):raise ValueError('Missing/duplicate cipher-suite names: manual review required')
 relevant=[r for r in records if r.get('profile')==profile]
 if not relevant:raise ValueError('No evidence for selected profile')
 observed={r['negotiated'] for r in relevant if r.get('returncode')==0 and r.get('negotiated') in SUITES}
 rejected={r['offer'] for r in relevant if r.get('offer') in SUITES and r.get('explicit_rejection') is True and r.get('returncode')!=0}
 conflict=observed&rejected;observed-=conflict;rejected-=conflict
 return {'profile':profile,'scope':'TLS 1.3 three-suite lab universe; evidence trusted, not authenticated','supported':sorted(d&observed),'undeclared':sorted(observed-d),'rejected_under_test_conditions':sorted(d&rejected),'unverified':sorted(d-observed-rejected-conflict),'conflicting_observations':sorted(conflict),'unsupported_declared_suites':sorted(d-set(SUITES)),'candidate_universe':SUITES,'conclusive_candidate_coverage':len(observed|rejected)/len(SUITES)}
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('cbom',type=pathlib.Path);p.add_argument('evidence',type=pathlib.Path);p.add_argument('--profile',required=True);a=p.parse_args();print(json.dumps(reconcile(json.loads(a.cbom.read_text()),json.loads(a.evidence.read_text()),a.profile),indent=2))
