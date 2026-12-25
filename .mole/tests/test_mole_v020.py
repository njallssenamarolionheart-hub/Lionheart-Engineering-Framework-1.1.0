"""Inert tests only. No malware, credentials, or live endpoints."""
import base64
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import mole

class TestV020(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
    def put(self,path,text):
        p=self.root/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text,encoding="utf-8")
    def scan(self):
        s=mole.Scan();mole.local_scan(self.root,s);return s
    def test_git_blob_sha(self):
        self.assertEqual(mole.git_blob_sha(b"hello\n"),"ce013625030ba8dba906f756967f9e9ca394464a")
    def test_known_blob_fingerprint_without_fetch(self):
        s=mole.Scan(); sha=next(iter(mole.KNOWN_BLOBS));s.fingerprint("renamed.bin",sha)
        self.assertEqual(s.findings,[{"path":"renamed.bin","rule":"HULUD-KNOWN-GIT-BLOB","severity":"high"}])
    def test_guard_integrity_not_self_alert(self):
        self.put(".mole/mole.py","deploy-pipeline-action")
        s=self.scan();self.assertIn(".mole/mole.py",s.hashes);self.assertFalse(s.findings)
    def test_guard_modified_drift(self):
        self.put(".mole/mole.py","initial")
        old=self.scan()
        self.put(".mole/mole.py","changed")
        new=self.scan();new.compare({"files":old.hashes})
        self.assertEqual(new.drift,[{"path":".mole/mole.py","change":"modified"}])
    def test_added_removed_and_modified(self):
        self.put("a/package.json","{}");self.put(".mcp.json","{}")
        old=self.scan()
        (self.root/"a/package.json").unlink()
        self.put(".mcp.json",'{"note":"changed"}')
        self.put("b/package.json","{}")
        new=self.scan();new.compare({"files":old.hashes})
        self.assertEqual({x["change"] for x in new.drift},{"added","removed","modified"})
    def test_mcp_review(self):
        self.put(".mcp.json",'{"mcpServers":{"local":{"command":"inert-example"}}}')
        rules={x["rule"] for x in self.scan().findings}
        self.assertIn("AGENT-EXECUTION-CONFIG-REVIEW",rules)
        self.assertIn("AGENT-EXECUTABLE-REFERENCE",rules)
    def test_escaped_json_key(self):
        self.put(".gemini/settings.json",r'{"h\u006foks":{"event":[]}}')
        self.assertIn("AGENT-EXECUTION-CONFIG-REVIEW",{f["rule"] for f in self.scan().findings})
    def test_jsonc_review_not_confirmed(self):
        self.put(".vscode/settings.json",'// comment\n{}')
        s=self.scan();self.assertIn("AGENT-STRUCTURED-PARSE-REVIEW",{f["rule"] for f in s.findings})
        self.assertFalse(s.coverage)
    def test_devcontainer_and_lockfiles(self):
        self.put(".devcontainer/devcontainer.json","{}")
        self.put("nested/package-lock.json","{}")
        self.put(".github/instructions/python.instructions.md","Conventions")
        self.assertEqual(len(self.scan().hashes),3)
    def test_known_action_variants_review(self):
        self.put(".github/workflows/job.yml","# deploy-utils-action")
        self.assertIn("HULUD-RELATED-MARKER",{f["rule"] for f in self.scan().findings})
    def test_protected_guard_hash_marker_does_not_trigger_exact(self):
        ds=self.scan(); self.assertEqual(ds.exact_blob_matches,set())
    def test_pinned_actions_privilege_review(self):
        self.put(".github/workflows/job.yml","permissions:\n  contents: write\n")
        self.assertIn("WORKFLOW-PRIVILEGED-PERMISSION",{f["rule"] for f in self.scan().findings})
    def test_tree_path_validation(self):
        for invalid in ("../x","/etc","x//y","x/./y","x\\y","x\x00y"):
            self.assertFalse(mole.valid_git_path(invalid))
        self.assertTrue(mole.valid_git_path("some/.github/workflows/x.yml"))
    def test_in_tree_baseline_rejected(self):
        self.put("baseline.json",'{"files":{}}')
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(mole.main(["--baseline",str(self.root/"baseline.json"),"local",str(self.root)]),2)
    def test_drift_block_policy(self):
        self.put("repo/package.json","{}")
        baseline=self.root/"base.json"
        baseline.write_text('{"files":{}}')
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(mole.main(["--baseline",str(baseline),"--block-drift","local",str(self.root/"repo")]),1)
    def test_review_without_block_drift(self):
        self.put("repo/package.json","{}")
        baseline=self.root/"base.json";baseline.write_text('{"files":{}}')
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(mole.main(["--baseline",str(baseline),"local",str(self.root/"repo")]),0)
    def test_exact_match_renamed_remote(self):
        sha=next(iter(mole.KNOWN_BLOBS))
        responses=[{"sha":"a"*40,"commit":{"tree":{"sha":"b"*40}}},
                   {"truncated":False,"tree":[{"path":"unknown.bin","type":"blob","mode":"100644","size":100,"sha":sha}]}]
        class Response:
            def __init__(self,obj): self.obj=obj
            def __enter__(self): return self
            def __exit__(self,*a): pass
            def read(self,*a): return json.dumps(self.obj).encode()
        class Opener:
            def open(self,req,timeout): return Response(responses.pop(0))
        with patch.object(mole,"build_opener",return_value=Opener()):
            s=mole.Scan();mole.github_scan("owner/repo","a"*40,s)
        self.assertEqual(s.tree_entries,1);self.assertEqual(s.count,0);self.assertEqual(len(s.exact_blob_matches),1)
    def test_mismatched_immutable_ref(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self,*a): pass
            def read(self,*a): return json.dumps({"sha":"b"*40,"commit":{"tree":{"sha":"c"*40}}}).encode()
        class Opener:
            def open(self,req,timeout): return Response()
        with patch.object(mole,"build_opener",return_value=Opener()):
            s=mole.Scan();self.assertIsNone(mole.github_scan("owner/repo","a"*40,s))
        self.assertTrue(s.coverage)
    def test_clean_base_comparison(self):
        def fake(repo,ref,scan):
            scan.inspect("package.json",b"{}" if ref=="a"*40 else b'{"name":"new"}')
            return ref
        out=io.StringIO()
        with patch.object(mole,"github_scan",side_effect=fake),contextlib.redirect_stdout(out):
            code=mole.main(["--block-drift","github","owner/repo","--ref","b"*40,"--compare-ref","a"*40])
        self.assertEqual(code,1)
        result=json.loads(out.getvalue())
        self.assertTrue(result["source"]["comparison_base_verified"])
        self.assertEqual(result["control_file_drift"][0]["change"],"modified")
    def test_unverified_base_is_incomplete(self):
        def fake(repo,ref,scan):
            if ref=="a"*40: scan.gap("<tree>","unavailable")
            return ref
        with patch.object(mole,"github_scan",side_effect=fake),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(mole.main(["github","owner/repo","--ref","b"*40,"--compare-ref","a"*40]),2)

if __name__=="__main__": unittest.main()
