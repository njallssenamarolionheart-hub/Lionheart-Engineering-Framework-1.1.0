import json, os, sqlite3, subprocess, sys, tempfile, unittest
from pathlib import Path
SCRIPT=Path(__file__).resolve().parents[2]/'skills/engineering-control/scripts/lef.py'
class ControlTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name); self.repo=self.base/'repo'; self.repo.mkdir()
        subprocess.run(['git','init','-q',str(self.repo)],check=True)
        self.source=self.repo/'main.py'; self.source.write_text('assert 1 + 1 == 2\n'); self.git('add','main.py')
        self.plan=self.base/'plan.json'; self.spec={'title':'fixture','implementer':'builder','risk':'standard','requirements':{'R1':'fixture assertion'},'checks':[{'name':'unit','kind':'test','argv':[sys.executable,'main.py'],'requirements':['R1'],'timeout':5}]}
    def git(self,*args): subprocess.run(['git','-C',str(self.repo),*args],check=True,capture_output=True)
    def runlef(self,*args,code=0):
        r=subprocess.run([sys.executable,str(SCRIPT),'--project',str(self.repo),*args],capture_output=True,text=True)
        self.assertEqual(r.returncode,code,r.stdout+r.stderr); return json.loads(r.stdout) if r.stdout else r.stderr
    def start(self): self.plan.write_text(json.dumps(self.spec)); return self.runlef('start','--plan',str(self.plan))
    def check(self,code=0): return self.runlef('check','unit','--execute',code=code)
    def review(self): self.runlef('review','--reviewer','auditor','--verdict','pass','--note','fixture reviewed')
    def approve(self): self.runlef('approve','--owner','owner','--note','fixture approved')
    def qualify(self): self.start(); self.check(); self.review(); self.approve(); return self.runlef('gate')
    def test_end_to_end(self):
        r=self.qualify(); self.assertEqual(r['release_gate'],'qualified'); self.assertEqual(r['ledger_events'],4); self.assertTrue(r['requirements']['R1']['evidence_current'])
    def test_missing_checks(self): self.start(); self.assertEqual(self.runlef('gate',code=2)['release_gate'],'blocked')
    def test_failed_check(self): self.source.write_text('assert False'); self.start(); self.assertEqual(self.check(2)['status'],'failed'); self.runlef('gate',code=2)
    def test_stale_source(self): self.qualify(); self.source.write_text('assert True'); self.assertIn('unit: stale evidence',self.runlef('gate',code=2)['blockers'])
    def test_untracked_source(self): self.qualify(); (self.repo/'new.py').write_text('x=1'); self.runlef('gate',code=2)
    def test_index_change(self): self.qualify(); self.source.write_text('x=1'); self.git('add','main.py'); self.source.write_text('assert 1 + 1 == 2\n'); self.runlef('gate',code=2)
    def test_approval_missing(self): self.start(); self.check(); self.review(); self.runlef('gate',code=2)
    def test_review_missing(self): self.start(); self.check(); self.runlef('approve','--owner','owner','--note','no review',code=2)
    def test_review_same_label(self): self.start(); self.check(); self.runlef('review','--reviewer','BUILDER','--verdict','pass','--note','bad',code=2)
    def test_check_rerun_invalidates(self): self.qualify(); self.check(); self.runlef('gate',code=2)
    def test_no_execute_flag(self): self.start(); self.runlef('check','unit',code=2); self.assertFalse(self.runlef('status')['checks'])
    def test_unknown_check(self): self.start(); self.runlef('check','unknown','--execute',code=2)
    def test_high_risk_needs_security(self): self.spec['risk']='high'; self.plan.write_text(json.dumps(self.spec)); self.runlef('start','--plan',str(self.plan),code=2)
    def test_unmapped_requirement(self): self.spec['requirements']['R2']='uncovered'; self.plan.write_text(json.dumps(self.spec)); self.runlef('start','--plan',str(self.plan),code=2)
    def test_timeout(self): self.spec['checks'][0].update(argv=[sys.executable,'-c','import time;time.sleep(3)'],timeout=1); self.start(); self.assertEqual(self.check(2)['status'],'timeout')
    def test_source_mutating_check(self): self.spec['checks'][0]['argv']=[sys.executable,'-c',"open('main.py','w').write('x=1')"]; self.start(); self.assertEqual(self.check(2)['status'],'source-changed')
    def test_tamper_detection(self):
        self.qualify(); db=sqlite3.connect(self.repo/'.git/lef-control/evidence.sqlite3'); db.execute("UPDATE events SET event='forged' WHERE seq=1"); db.commit(); db.close(); self.runlef('audit',code=2); self.runlef('gate',code=2)
    def test_external_anchor(self): self.start(); head=self.runlef('audit')['head']; self.runlef('audit','--expected-head',head); self.check(); self.runlef('audit','--expected-head',head,code=2)
    def test_replace_explicit_history(self): self.start(); self.runlef('start','--plan',str(self.plan),code=2); self.runlef('start','--plan',str(self.plan),'--replace'); self.assertEqual(len(self.runlef('history')),2)
    def test_rejected_review(self): self.start(); self.check(); self.runlef('review','--reviewer','auditor','--verdict','fail','--note','fixture reject'); self.runlef('gate',code=2)
    def test_ignored_files_outside_scope(self):
        (self.repo/'.gitignore').write_text('ignored.txt\n'); self.qualify(); (self.repo/'ignored.txt').write_text('not covered'); self.runlef('gate')
    def test_launch_error(self): self.spec['checks'][0]['argv']=['nonexistent-lef-fixture-executable-123']; self.start(); self.assertEqual(self.check(2)['status'],'launch-error')
if __name__=='__main__': unittest.main(verbosity=2)
