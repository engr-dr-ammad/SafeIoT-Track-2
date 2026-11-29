import unittest,json,pathlib
from verify import reconcile
from run import cbom,SUITES
R=pathlib.Path(__file__).resolve().parent/'results'
class ReconciliationTests(unittest.TestCase):
 def test_all(self):
  rows=json.loads((R/'tls_probes.json').read_text()); mutations=json.loads((R/'mutations.json').read_text())
  for m in mutations:
   x=reconcile(cbom(m['declared']),rows,m['profile']);self.assertEqual(x['undeclared'],m['truth_undeclared']);self.assertEqual(x['rejected_under_test_conditions'],m['truth_extra']);self.assertEqual(x['conclusive_candidate_coverage'],1)
 def test_partial_is_unknown(self):
  rows=json.loads((R/'tls_probes.json').read_text());x=reconcile(cbom(SUITES),[r for r in rows if r['offer']=='default'],'D');self.assertEqual(len(x['unverified']),2);self.assertEqual(x['rejected_under_test_conditions'],[])
 def test_conflicting_evidence(self):
  s=SUITES[0];rows=[{'profile':'A','offer':s,'negotiated':s,'returncode':0},{'profile':'A','offer':s,'explicit_rejection':True,'returncode':1}];x=reconcile(cbom([s]),rows,'A');self.assertEqual(x['conflicting_observations'],[s]);self.assertEqual(x['supported'],[])
 def test_wrong_profile(self):
  with self.assertRaises(ValueError):reconcile(cbom(SUITES),[],'A')
 def test_outside_scope(self):
  s='TLS_OTHER';rows=json.loads((R/'tls_probes.json').read_text());x=reconcile(cbom([s]),rows,'A');self.assertEqual(x['unverified'],[s]);self.assertEqual(x['unsupported_declared_suites'],[s])
if __name__=='__main__':unittest.main()
