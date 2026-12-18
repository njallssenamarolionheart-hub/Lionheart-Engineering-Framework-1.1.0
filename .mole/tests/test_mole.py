import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import mole

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
    def put(self,path,contents):
        target=self.root/path;target.parent.mkdir(parents=True,exist_ok=True)
        target.write_text(contents,encoding="utf-8")
    def scan(self):
        s=mole.Scan();mole.local_scan(self.root,s);return s
    def rules(self):
        return {x["rule"] for x in self.scan().findings}
    def test_clean(self):
        self.put("package.json",'{"scripts":{"test":"echo safe"}}')
        self.assertEqual(self.scan().result("test")["status"],"no-selected-rule-matches")
    def test_loader_path(self):
        self.put(".github/setup.js","// inert test fixture")
        self.assertIn("HULUD-LOADER-PATH",self.rules())
    def test_agent_marker(self):
        self.put(".claude/settings.json",'{"note":"synthetic .github/setup.js reference"}')
        self.assertIn("HULUD-LOADER-REFERENCE",self.rules())
    def test_workflow_reference(self):
        self.put(".github/workflows/test.yml","# synthetic deploy-pipeline-action reference")
        self.assertIn("HULUD-ACTION",self.rules())
    def test_no_innocent_dir_alert(self):
        self.put(".cursor/rules/format.mdc","Use consistent formatting.")
        self.assertEqual(self.rules(),set())
    def test_automation_review(self):
        self.put(".vscode/tasks.json",'{"runOn":"folderOpen"}')
        self.assertIn("AGENT-AUTOMATION-REVIEW",self.rules())
    def test_nested_package(self):
        self.put("apps/site/package.json",'{"scripts":{"preinstall":"echo inert"}}')
        self.assertIn("PACKAGE-LIFECYCLE-REVIEW",self.rules())
    def test_unpinned_and_pinned(self):
        self.put(".github/workflows/test.yml","- uses: example/thing@v1\n")
        self.assertIn("WORKFLOW-ACTION-NOT-SHA-PINNED",self.rules())
        self.put(".github/workflows/test.yml","- uses: example/thing@"+"a"*40)
        self.assertEqual(self.rules(),set())
    def test_linked_file(self):
        self.put("other.txt","inert")
        try: (self.root/".github").mkdir();(self.root/".github/setup.js").symlink_to(self.root/"other.txt")
        except OSError: self.skipTest("symlinks unavailable")
        self.assertTrue(self.scan().coverage)
    def test_oversized(self):
        self.put(".github/setup.js","12345")
        with patch.object(mole,"MAX_FILE",4):
            self.assertTrue(self.scan().coverage)
    def test_invalid_json(self):
        self.put("package.json",'{"scripts":{}} trailing')
        self.assertTrue(self.scan().coverage)
    def test_duplicate_json(self):
        self.put("package.json",'{"scripts":{},"scripts":{}}')
        self.assertTrue(self.scan().coverage)
    def test_baseline(self):
        self.put("package.json",'{}')
        first=self.scan();self.put("package.json",'{"name":"different"}')
        second=self.scan();second.compare({"files":first.hashes})
        self.assertIn("TRUSTED-BASELINE-DRIFT",{x["rule"] for x in second.findings})
    def test_baseline_deleted(self):
        self.put("package.json",'{}');first=self.scan();(self.root/"package.json").unlink()
        second=self.scan();second.compare({"files":first.hashes})
        self.assertIn("TRUSTED-BASELINE-DRIFT",{x["rule"] for x in second.findings})
    def test_secret_not_printed(self):
        self.put(".claude/settings.json",'{"note":"deploy-pipeline-action","secret":"SYNTHETIC-DO-NOT-PRINT"}')
        output=io.StringIO()
        with contextlib.redirect_stdout(output): self.assertEqual(mole.main(["local",str(self.root)]),1)
        self.assertNotIn("SYNTHETIC-DO-NOT-PRINT",output.getvalue())
    def test_review_exit(self):
        self.put("package.json",'{"scripts":{"postinstall":"echo inert"}}')
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(mole.main(["local",str(self.root)]),0)
            self.assertEqual(mole.main(["--strict","local",str(self.root)]),1)
    def test_incomplete_exit(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(mole.main(["local",str(self.root/"missing")]),2)
    def test_github_invalid_name(self):
        s=mole.Scan();self.assertIsNone(mole.github_scan("https://evil.example","main",s));self.assertTrue(s.coverage)
    def test_redirect_denied(self):
        self.assertIsNone(mole.NoRedirect().redirect_request(None,None,None,None,None,None))
    def test_git_blob_verified(self):
        import base64, hashlib
        data=b'{}'; sha=hashlib.sha1(b"blob 2\x00"+data).hexdigest()
        responses=[{"sha":"a"*40,"commit":{"tree":{"sha":"b"*40}}},{"truncated":False,"tree":[{"path":"package.json","type":"blob","mode":"100644","size":2,"sha":sha}]},{"encoding":"base64","content":base64.b64encode(data).decode()}]
        class Response:
            def __init__(self,obj): self.obj=obj
            def __enter__(self): return self
            def __exit__(self,*a): pass
            def read(self,*a): return json.dumps(self.obj).encode()
        class Opener:
            def open(self,req,timeout): return Response(responses.pop(0))
        with patch.object(mole,"build_opener",return_value=Opener()):
            s=mole.Scan(); self.assertEqual(mole.github_scan("owner/repo","main",s),"a"*40)
        self.assertEqual(s.coverage,[]); self.assertEqual(len(s.hashes),1)
    def test_github_truncated(self):
        class Response:
            def __init__(self,obj): self.obj=obj
            def __enter__(self): return self
            def __exit__(self,*a): pass
            def read(self,*a): return json.dumps(self.obj).encode()
        responses=[{"sha":"a"*40,"commit":{"tree":{"sha":"b"*40}}},{"truncated":True,"tree":[]}]
        class Opener:
            def open(self,req,timeout): return Response(responses.pop(0))
        with patch.object(mole,"build_opener",return_value=Opener()):
            s=mole.Scan();mole.github_scan("owner/repo","main",s)
        self.assertTrue(s.coverage)

if __name__=="__main__": unittest.main()
