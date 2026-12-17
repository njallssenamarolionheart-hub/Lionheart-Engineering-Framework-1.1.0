import importlib.util, hashlib, json, unittest
from pathlib import Path
S=Path(__file__).resolve().parents[2]/'skills/director/scripts/benchmark.py'
s=importlib.util.spec_from_file_location('bench',S); b=importlib.util.module_from_spec(s); s.loader.exec_module(b)
class BenchmarkTest(unittest.TestCase):
    def setUp(self):
        self.m={'schema':1,'configuration':{'model':'fixture','revision':'1','token_budget':100,'time_budget_seconds':10,'grader_revision':'1','environment':'synthetic'},'tasks':['one','two']}
        h=hashlib.sha256(json.dumps(self.m,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        self.a={'manifest_sha256':h,'system':'baseline','observations':{k:{'passed':False,'seconds':2,'tokens':100,'regressions':0} for k in self.m['tasks']}}
        self.b=json.loads(json.dumps(self.a)); self.b['system']='candidate'; self.b['observations']['one'].update(passed=True,tokens=50)
    def test_comparison(self):
        r=b.compare(self.m,self.a,self.b); self.assertEqual(r['success_percentage_point_change'],50); self.assertEqual(r['relative_reductions_percent']['tokens'],25); self.assertIsNone(r['relative_reductions_percent']['regressions'])
    def test_manifest_mismatch(self):
        self.b['manifest_sha256']='bad'
        with self.assertRaises(ValueError): b.compare(self.m,self.a,self.b)
    def test_missing_observation(self):
        del self.b['observations']['one']
        with self.assertRaises(ValueError): b.compare(self.m,self.a,self.b)
    def test_invalid_measurement(self):
        self.b['observations']['one']['seconds']=float('nan')
        with self.assertRaises(ValueError): b.compare(self.m,self.a,self.b)
    def test_same_system(self):
        self.b['system']=self.a['system']
        with self.assertRaises(ValueError): b.compare(self.m,self.a,self.b)
if __name__=='__main__': unittest.main(verbosity=2)
