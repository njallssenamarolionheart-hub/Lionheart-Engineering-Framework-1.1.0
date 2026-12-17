import contextlib, importlib.util, json, os, sqlite3, subprocess, sys, tempfile, time, unittest
from pathlib import Path
from unittest.mock import patch
SCRIPT=Path(__file__).resolve().parents[2]/'skills/director/scripts/director.py'
spec=importlib.util.spec_from_file_location('director',SCRIPT); d=importlib.util.module_from_spec(spec); spec.loader.exec_module(d)

@unittest.skipUnless(os.name=='posix' and __import__('shutil').which('openssl'), 'POSIX and OpenSSL required')
class DirectorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys=tempfile.TemporaryDirectory(); cls.basekeys=Path(cls.keys.name)
        for name in ('owner','reviewer','other'):
            subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',str(cls.basekeys/(name+'.pem'))],check=True,capture_output=True)
            subprocess.run(['openssl','pkey','-in',str(cls.basekeys/(name+'.pem')),'-pubout','-out',str(cls.basekeys/(name+'.pub'))],check=True,capture_output=True)
    @classmethod
    def tearDownClass(cls): cls.keys.cleanup()
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.base=Path(self.tmp.name); self.repo=self.base/'repo'; self.repo.mkdir()
        subprocess.run(['git','init','-q',str(self.repo)],check=True); (self.repo/'example.py').write_text('assert 1+1==2\n')
        subprocess.run(['git','-C',str(self.repo),'add','example.py'],check=True)
        self.plan={'title':'Synthetic demo','max_parallel':2,'budget_seconds':20,'tasks':[self.task('a'),self.task('b',['a'])]}; self.file=self.base/'plan.json'; self.count=0
    def task(self,id,deps=None,**kw):
        return dict({'id':id,'role':'benchmark','backend':'trusted-local','depends_on':deps or [],'timeout':2,'attempts':1,'argv':[sys.executable,'example.py']},**kw)
    def cli(self,*args,code=0):
        r=subprocess.run([sys.executable,str(SCRIPT),'--project',str(self.repo),*args],capture_output=True,text=True,timeout=30)
        self.assertEqual(r.returncode,code,r.stdout+r.stderr); return json.loads(r.stdout) if r.stdout else r.stderr
    def init(self,code=0,reviewer='reviewer'):
        self.file.write_text(json.dumps(self.plan)); return self.cli('init','--plan',str(self.file),'--owner-public-key',str(self.basekeys/'owner.pub'),'--reviewer-public-key',str(self.basekeys/(reviewer+'.pub')),code=code)
    def sign(self,purpose,key=None,code=0):
        self.count+=1; req=self.base/f'request{self.count}'; sig=self.base/f'sig{self.count}'
        self.cli('request',purpose,'--out',str(req)); key=key or ('reviewer' if purpose=='review' else 'owner')
        subprocess.run(['openssl','pkeyutl','-sign','-rawin','-inkey',str(self.basekeys/(key+'.pem')),'-in',str(req),'-out',str(sig)],check=True,capture_output=True)
        return self.cli('authorize',purpose,'--signature',str(sig),code=code)
    def execute(self,code=0): return self.cli('run','--allow-trusted-local',code=code)
    def begin(self): self.init(); self.sign('execute')
    def test_complete_signed_workflow(self):
        self.begin(); r=self.execute(); self.assertEqual(r['completed_tasks'],2); self.assertEqual(r['gate'],'blocked'); self.sign('review'); self.sign('release'); self.assertEqual(self.cli('gate')['gate'],'qualified'); self.assertEqual(self.execute()['results']['a']['attempt_count'],1)
    def test_unsigned_run(self): self.init(); self.execute(2)
    def test_wrong_signature(self): self.init(); self.sign('execute','other',code=2); self.execute(2)
    def test_role_key_separation(self): self.init(code=2,reviewer='owner')
    def test_cycle(self): self.plan['tasks'][0]['depends_on']=['b']; self.init(code=2)
    def test_unknown_dep(self): self.plan['tasks'][0]['depends_on']=['missing']; self.init(code=2)
    def test_local_opt_in(self): self.begin(); self.cli('run',code=2)
    def test_source_changed(self): self.begin(); (self.repo/'example.py').write_text('assert True'); self.execute(2)
    def test_failed_dependency(self): self.plan['tasks'][0]['argv']=[sys.executable,'-c','raise SystemExit(1)']; self.begin(); r=self.execute(2); self.assertEqual(r['results']['b']['status'],'pending'); self.assertEqual(r['results']['a']['status'],'failed')
    def test_retry_limit(self): self.plan['tasks'][0].update(argv=[sys.executable,'-c','raise SystemExit(1)'],attempts=2); self.begin(); r=self.execute(2); self.assertEqual(r['results']['a']['attempt_count'],2)
    def test_budget(self): self.plan['budget_seconds']=2; self.begin(); r=self.execute(2); self.assertEqual(r['reserved_task_seconds'],2); self.assertIn('Budget exhausted',r['recommendations'][0])
    def test_timeout(self): self.plan['tasks'][0].update(argv=[sys.executable,'-c','import time;time.sleep(5)'],timeout=1); self.begin(); self.assertEqual(self.execute(2)['results']['a']['attempts'][0]['outcome'],'timeout')
    def test_output_limit(self): self.plan['tasks'][0]['argv']=[sys.executable,'-c','print("x"*1000000)']; self.begin(); self.assertEqual(self.execute(2)['results']['a']['attempts'][0]['outcome'],'output-limit')
    def test_snapshot_copy(self): self.plan['tasks'][0]['argv']=[sys.executable,'-c','open("example.py","w").write("changed")']; self.begin(); self.execute(); self.assertEqual((self.repo/'example.py').read_text(),'assert 1+1==2\n')
    def test_ignored_file_not_staged(self):
        (self.repo/'.gitignore').write_text('hidden.txt\n'); (self.repo/'hidden.txt').write_text('synthetic'); self.plan['tasks'][0]['argv']=[sys.executable,'-c','import pathlib;assert not pathlib.Path("hidden.txt").exists()']; self.begin(); self.execute()
    def test_environment_filtered(self):
        self.plan['tasks'][0]['argv']=[sys.executable,'-c','import os;assert "LEF_TEST_SECRET" not in os.environ']; self.begin()
        with patch.dict(os.environ,{'LEF_TEST_SECRET':'fixture'}): self.execute()
    def test_symlink_rejected(self): (self.repo/'link').symlink_to(self.base/'outside'); self.begin(); self.execute(2)
    def test_tamper_detected(self):
        self.init(); db=sqlite3.connect(self.repo/'.git/lef-director/director.sqlite3'); db.execute("UPDATE journal SET event='forged'"); db.commit(); db.close(); self.cli('audit',code=2)
    def test_anchor(self): self.init(); head=self.cli('audit')['head']; self.cli('audit','--expected-head',head); self.sign('execute'); self.cli('audit','--expected-head',head,code=2)
    def test_review_cannot_precede_execution(self): self.begin(); self.cli('request','review','--out',str(self.base/'bad'),code=2)
    def test_release_requires_review(self): self.begin(); self.execute(); self.cli('request','release','--out',str(self.base/'bad'),code=2)
    def test_review_requires_correct_key(self): self.begin(); self.execute(); self.sign('review','owner',code=2)
    def test_replay_rejected(self):
        self.begin(); oldsig=self.base/'sig1'; self.cli('init','--plan',str(self.file),'--owner-public-key',str(self.basekeys/'owner.pub'),'--reviewer-public-key',str(self.basekeys/'reviewer.pub'),'--replace'); self.cli('authorize','execute','--signature',str(oldsig),code=2)
    def test_interrupted_requires_new_run(self):
        self.begin(); db=d.connect(self.repo/'.git/lef-director'); s,_,_=d.load(db); s['results']['a']['status']='running'; d.save(db,s,'fixture-interruption'); db.close(); self.execute(2); self.assertEqual(self.cli('status')['results']['a']['status'],'interrupted'); self.execute(2)
    def test_single_writer(self):
        self.init()
        with d.writer_lock(self.repo/'.git/lef-director'): self.cli('run',code=2); self.cli('status')
    def test_parallel_scheduler_mock(self):
        self.plan['tasks']=[dict(id=x,role='architect',backend='codex-readonly',depends_on=[],timeout=2,attempts=1,prompt='synthetic') for x in ['a','b']]; self.begin(); db=d.connect(self.repo/'.git/lef-director'); s,_,_=d.load(db)
        import threading
        barrier=threading.Barrier(2,timeout=2)
        def fake(*args): barrier.wait(); return {'outcome':'passed'}
        with patch.object(d.shutil,'which',return_value='/fake/codex'),patch.object(d,'run_task',side_effect=fake): d.run_schedule(db,s,self.repo,False,True)
        self.assertTrue(d.completed(s)); db.close()
    def test_container_digest_required(self): self.plan['tasks'][0].update(backend='container',image='python:latest'); self.init(code=2)
    def test_codex_opt_in(self): self.plan['tasks']=[dict(id='a',role='architect',backend='codex-readonly',depends_on=[],timeout=2,attempts=1,prompt='synthetic')]; self.begin(); self.execute(2)
    def test_missing_backend_fails_closed(self):
        self.plan['tasks']=[dict(id='a',role='architect',backend='codex-readonly',depends_on=[],timeout=2,attempts=1,prompt='synthetic')]; self.begin(); db=d.connect(self.repo/'.git/lef-director'); s,_,_=d.load(db)
        with patch.object(d.shutil,'which',return_value=None):
            with self.assertRaises(d.Blocked): d.run_schedule(db,s,self.repo,False,True)
        db.close()
    def test_stale_after_qualification(self): self.begin(); self.execute(); self.sign('review'); self.sign('release'); (self.repo/'example.py').write_text('assert False'); self.cli('gate',code=2)

if __name__=='__main__': unittest.main(verbosity=2)
