import unittest,json,pathlib,copy
from claim_report import *
from run import cbom
R=pathlib.Path(__file__).parent/'results'
class Tests(unittest.TestCase):
 def setUp(self):self.records=json.loads((R/'nginx_probes.json').read_text())
 def test_all_mutations(self):
  rows=json.loads((R/'nginx_mutations.json').read_text())
  for x in rows:
   for client in ('openssl','curl'):
    z=reconcile(x['cbom'],self.records,x['profile'],client);self.assertEqual(z['runtime_undeclared'],x['truth_missing']);self.assertEqual(z['rejected_under_test_conditions'],x['truth_extra'])
 def test_7_regions(self):self.assertEqual(seven_regions(set('abcd'),set('abef'),set('aceg')),{'111':['a'],'101':['c'],'110':['b'],'100':['d'],'011':['e'],'001':['g'],'010':['f']})
 def test_normalization(self):self.assertEqual(normalize({'identifiers':['0x1301']}),SUITES[0]);self.assertRaises(ValueError,normalize,{'name':SUITES[0],'identifiers':['0x1302']})
 def test_missing_profile(self):self.assertRaises(ValueError,reconcile,cbom([]),self.records,'no','curl')
 def test_duplicate(self):
  x=cbom([SUITES[0]]);x['components'][0]['cryptoProperties']['protocolProperties']['cipherSuites'].append({'identifiers':['0x1301']});self.assertRaises(ValueError,reconcile,x,self.records,'N1','curl')
 def test_mixed_config(self):
  x=copy.deepcopy(self.records);x[0]['config_sha256']='different';self.assertRaises(ValueError,reconcile,cbom([]),x,'N1','openssl')
 def test_partial(self):
  rec=[r for r in self.records if r['offer']=='default'];z=reconcile(cbom(SUITES),rec,'N1','curl');self.assertEqual(len(z['unknown']),2)
 def test_nonce(self):
  rows=json.loads((R/'stress_results.json').read_text());self.assertTrue(all(nonce_report(x)['status']=='inconclusive' for x in rows[-4:]))
if __name__=='__main__':unittest.main()
