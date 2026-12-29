"""Inert monitor fixtures; no external calls, real credentials or malware."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import mole
import mole_monitor as m

A="a"*40
B="b"*40
C="c"*40
REPO="example/project"

def branch(name="main", head=A, protected=True):
    return {"name":name,"sha":head,"protected":protected}

def inventory(branches=None, default="main", ident=101, repo=REPO):
    return {"repository":repo,"repository_id":ident,"default_branch":default,
            "branches":[branch()] if branches is None else branches,"observed_at":"2026-12-28T00:00:00Z"}

class FakeClient:
    def __init__(self, observations):
        self.observations=list(observations)
        self.current=None
        self.calls=[]
    def get(self,suffix):
        self.calls.append(suffix)
        if suffix=="":
            self.current=self.observations.pop(0)
            if isinstance(self.current,Exception): raise self.current
            return {"full_name":self.current["repository"],"id":self.current["repository_id"],
                    "default_branch":self.current["default_branch"]},False
        n=int(suffix.split("=")[-1])
        entries=self.current["branches"]
        part=entries[(n-1)*100:n*100]
        return [{"name":b["name"],"commit":{"sha":b["sha"]},"protected":b["protected"]} for b in part],n*100<len(entries)

class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
    def client(self,first=None,second=None):
        first=inventory() if first is None else first
        return FakeClient([first,first if second is None else second])
    def test_roundtrip(self):
        p=self.root/"snapshot.json"; m.write_snapshot(p,inventory())
        self.assertEqual(m.read_snapshot(p,REPO),inventory())
    def test_snapshot_tamper(self):
        e=m.envelope(inventory()); e["inventory"]["branches"][0]["sha"]=B
        with self.assertRaises(ValueError): m.verify_envelope(e,REPO)
    def test_wrong_repo(self):
        e=m.envelope(inventory())
        with self.assertRaises(ValueError): m.verify_envelope(e,"other/repo")
    def test_snapshot_casefold(self):
        self.assertEqual(m.verify_envelope(m.envelope(inventory()),"EXAMPLE/PROJECT")["repository"],REPO)
    def test_snapshot_duplicate_branch(self):
        with self.assertRaises(ValueError): m.envelope(inventory([branch(),branch()]))
    def test_missing_default(self):
        with self.assertRaises(ValueError): m.envelope(inventory([branch("dev")]))
    def test_invalid_branch_sha(self):
        with self.assertRaises(ValueError): m.envelope(inventory([branch(head="bad")]))
    def test_opaque_64_hex_inventory(self):
        d=inventory([branch(head="d"*64)])
        self.assertEqual(m.verify_envelope(m.envelope(d),REPO),d)
    def test_unsupported_64_hex_scan_incomplete(self):
        def never(*a): self.fail("unsupported identity must not reach scanner")
        d=inventory([branch(head="d"*64)])
        report=m.monitor(REPO,mode="default",client=self.client(d),scanner=never)
        self.assertTrue(report["inventory_stable"])
        self.assertEqual(m.exit_code(report),2)
    def test_non_boolean_protection(self):
        with self.assertRaises(ValueError): m.envelope(inventory([branch(protected=1)]))
    def test_no_overwrite(self):
        p=self.root/"snapshot.json";p.write_text("original")
        with self.assertRaises(FileExistsError): m.write_snapshot(p,inventory())
        self.assertEqual(p.read_text(),"original")
    def test_linked_baseline(self):
        p=self.root/"actual";m.write_snapshot(p,inventory())
        q=self.root/"link"
        try: q.symlink_to(p)
        except OSError: self.skipTest("symlink unsupported")
        with self.assertRaises(ValueError): m.read_snapshot(q,REPO)
    def test_snapshot_excessive(self):
        p=self.root/"snapshot";p.write_bytes(b"a"*(m.MAX_SNAPSHOT+1))
        with self.assertRaises(ValueError): m.read_snapshot(p,REPO)
    def test_compare_all_change_types(self):
        previous=inventory([branch(),branch("remove"),branch("stay",C)])
        current=inventory([branch(head=B,protected=False),branch("add"),branch("stay",C)],default="add")
        changes=m.compare_inventory(previous,current)
        self.assertEqual({x["type"] for x in changes},{"default_branch_changed","branch_added","branch_removed","head_changed","protection_changed"})
    def test_compare_repository_recreated(self):
        with self.assertRaises(ValueError): m.compare_inventory(inventory(),inventory(ident=102))
    def test_inventory_only_never_scan(self):
        def never(*a): self.fail("scanner called")
        report=m.monitor(REPO,client=self.client(),scanner=never)
        self.assertTrue(report["inventory_stable"])
        self.assertEqual(report["uninspected_branches"],["main"])
        self.assertEqual(report["inspected_branches"],[])
        self.assertEqual(m.exit_code(report),0)
    def test_empty_inventory(self):
        report=m.monitor(REPO,client=self.client(inventory([])),mode="all")
        self.assertTrue(report["inventory_stable"])
        self.assertEqual(report["coverage_gaps"],[])
    def test_unprotected_policy(self):
        report=m.monitor(REPO,client=self.client(inventory([branch(protected=False)])))
        self.assertEqual(report["unprotected_branches"],["main"])
        self.assertEqual(m.exit_code(report,require_protection=True),1)
    def test_drift_optional_policy(self):
        report=m.monitor(REPO,inventory(),client=self.client(inventory([branch(head=B)])))
        self.assertTrue(report["baseline_compared"])
        self.assertEqual(m.exit_code(report),0)
        self.assertEqual(m.exit_code(report,block_changes=True),1)
    def test_changed_ref_only(self):
        current=inventory([branch(head=B),branch("dev",C)])
        prev=inventory([branch(),branch("dev",C)])
        calls=[]
        def scan(repo,ref,result):
            calls.append(ref);return ref
        report=m.monitor(REPO,prev,"changed",self.client(current),scan)
        self.assertEqual(calls,[B])
        self.assertEqual(report["uninspected_branches"],["dev"])
    def test_changed_requires_baseline(self):
        report=m.monitor(REPO,mode="changed",client=self.client())
        self.assertEqual(m.exit_code(report),2)
    def test_high_finding_action(self):
        def scan(repo,ref,s):
            s.add("path","SYNTHETIC-TEST","high");return ref
        report=m.monitor(REPO,mode="default",client=self.client(),scanner=scan)
        self.assertEqual(report["blocking_findings"],1)
        self.assertEqual(report["triage"]["action"],"hold_and_investigate")
        self.assertEqual(m.exit_code(report),1)
    def test_coverage_precedes_exit_but_urgent_triage(self):
        def scan(repo,ref,s):
            s.gap("path","inert missing fixture");s.add("other","SYNTHETIC-TEST","high");return ref
        report=m.monitor(REPO,mode="default",client=self.client(),scanner=scan)
        self.assertEqual(m.exit_code(report),2)
        self.assertEqual(report["triage"]["priority"],"urgent")
    def test_immutable_ref_mismatch(self):
        report=m.monitor(REPO,mode="default",client=self.client(),scanner=lambda *a:B)
        self.assertEqual(m.exit_code(report),2)
    def test_scan_limit(self):
        d=inventory([branch()]+[branch("dev-"+str(i)) for i in range(5)])
        report=m.monitor(REPO,mode="all",client=self.client(d),scanner=lambda r,ref,s:ref)
        self.assertEqual(len(report["inspected_branches"]),m.MAX_SCAN_BRANCHES)
        self.assertEqual(m.exit_code(report),2)
    def test_inventory_changed(self):
        report=m.monitor(REPO,client=self.client(inventory(),inventory([branch(head=B)])))
        self.assertFalse(report["inventory_stable"])
        self.assertEqual(m.exit_code(report),2)
    def test_second_read_failed(self):
        report=m.monitor(REPO,client=self.client(inventory(),OSError("synthetic")))
        self.assertEqual(m.exit_code(report),2)
        self.assertFalse(report["inventory_stable"])
    def test_first_read_failed_no_secret(self):
        report=m.monitor(REPO,client=FakeClient([OSError("SYNTHETIC-NOT-FOR-LOG")]))
        self.assertNotIn("SYNTHETIC-NOT-FOR-LOG",json.dumps(report))
        self.assertEqual(m.exit_code(report),2)
    def test_pagination(self):
        d=inventory([branch()]+[branch("dev-"+str(i)) for i in range(101)])
        c=self.client(d)
        result=m.monitor(REPO,client=c)
        self.assertEqual(len(result["inventory"]["branches"]),102)
        self.assertIn("/branches?per_page=100&page=2",c.calls)
        self.assertTrue(result["inventory_stable"])
    def test_pagination_limit(self):
        d=inventory([branch()]+[branch("dev-"+str(i)) for i in range(501)])
        result=m.monitor(REPO,client=self.client(d))
        self.assertEqual(m.exit_code(result),2)
    def test_identity_mismatch(self):
        result=m.monitor(REPO,inventory(ident=100),client=self.client())
        self.assertEqual(m.exit_code(result),2)
        self.assertFalse(result["baseline_compared"])
    def test_readonly_client_rejects_arbitrary_suffix(self):
        client=m.GitHubReadOnly(REPO)
        with self.assertRaises(ValueError): client.get("/actions/secrets")
    def test_cli_observation(self):
        p=self.root/"obs.json"
        with patch.object(m,"GitHubReadOnly",return_value=self.client()),contextlib.redirect_stdout(io.StringIO()):
            code=m.main([REPO,"--save-observation",str(p)])
        self.assertEqual(code,0);self.assertTrue(p.exists());m.read_snapshot(p,REPO)
    def test_cli_unstable_no_snapshot(self):
        p=self.root/"obs.json"
        with patch.object(m,"GitHubReadOnly",return_value=self.client(inventory(),inventory([branch(head=B)]))),contextlib.redirect_stdout(io.StringIO()):
            code=m.main([REPO,"--save-observation",str(p)])
        self.assertEqual(code,2);self.assertFalse(p.exists())
    def test_cli_bad_baseline_no_network(self):
        p=self.root/"bad";p.write_text("{}")
        with patch.object(m,"GitHubReadOnly",side_effect=AssertionError("must not reach network")),contextlib.redirect_stdout(io.StringIO()):
            code=m.main([REPO,"--approved-baseline",str(p)])
        self.assertEqual(code,2)
    def test_http_get_fixed_host_no_secret_in_url(self):
        client=m.GitHubReadOnly(REPO)
        seen=[]
        class Response:
            headers={}
            def __enter__(self): return self
            def __exit__(self,*a): pass
            def read(self,*a): return b"{}"
        class Opener:
            def open(self,request,timeout):
                seen.append((request.full_url,request.get_method()));return Response()
        client.opener=Opener();client.get("")
        self.assertEqual(seen,[("https://api.github.com/repos/"+REPO,"GET")])

if __name__=="__main__": unittest.main()
