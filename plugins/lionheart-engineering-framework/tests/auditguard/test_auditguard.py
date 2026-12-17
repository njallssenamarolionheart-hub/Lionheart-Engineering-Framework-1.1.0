"""AUDITOR/GUARDIAN synthetic trust and evidence tests."""
import copy
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

script = Path(__file__).resolve().parents[2] / "skills/auditor/scripts/auditguard.py"
spec = importlib.util.spec_from_file_location("auditguard", script)
ag = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ag)
s = ag.sentinel
OPENSSL = os.environ.get("LEF_TEST_OPENSSL") or shutil.which("openssl")

def run(*args, cwd=None):
    return subprocess.check_output(list(args), cwd=cwd, stderr=subprocess.DEVNULL)

@unittest.skipUnless(OPENSSL, "OpenSSL required")
class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.base = Path(cls.temp.name).resolve()
        cls.repo = cls.base / "repo"
        cls.repo.mkdir()
        run("git", "init", "-q", cwd=cls.repo)
        (cls.repo/"app.py").write_text("print(1)\n")
        run("git", "add", "app.py", cwd=cls.repo)
        run("git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "fixture", cwd=cls.repo)
        cls.commit = s.commit_id(cls.repo, "HEAD")
        cls.scan = s.inspect(cls.repo, cls.commit)
        cls.keys = {}
        for role in ("reviewer", "owner", "scanner"):
            private = cls.base / (role + "-fixture.key")
            public = cls.base / (role + "-fixture.pem")
            run(OPENSSL, "genpkey", "-algorithm", "ED25519", "-out", str(private))
            run(OPENSSL, "pkey", "-in", str(private), "-pubout", "-out", str(public))
            cls.keys[role] = (private, public.read_bytes())
        cls.now = int(time.time())
        cls.fixture = cls.base / "fixture"
        cls.fixture.mkdir()
        cls.policy_template = {
            "schema": 1,
            "keys": {role: s.sha(pair[1]) for role, pair in cls.keys.items()},
            "checks": [{"id": "unit", "minimum_passed": 2}, {"id": "regression", "minimum_passed": 1}],
            "requirements": [{"id": "REQ1", "checks": ["unit", "regression"]}],
            "operation": {"action": "publish-source", "repository": "example/demo",
                          "ref": "refs/heads/main", "expected_base": cls.commit},
            "security_tools": []}
        trust = cls.fixture / "trust"
        evidence = cls.fixture / "evidence"
        trust.mkdir()
        evidence.mkdir()
        (evidence/"logs").mkdir()
        (evidence/"security").mkdir()
        for role, (_, public) in cls.keys.items():
            (trust/(role+".pem")).write_bytes(public)
        policy_raw = s.canonical(cls.policy_template)
        (trust/"policy.json").write_bytes(policy_raw)
        cls.pin = s.sha(policy_raw)
        for tool, report in {
            "gitleaks": [], "semgrep": {"errors": [], "results": []},
            "trivy": {"SchemaVersion": 2, "Results": [{"Target": "app.py"}]},
            "syft": {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []},
        }.items():
            folder = evidence/"security"/tool
            folder.mkdir()
            raw = s.canonical(report)
            (folder/"report.json").write_bytes(raw)
            cls.sign(folder, "manifest", "scanner", {
                "schema": 1, "tool": tool, "tool_version": "synthetic",
                "commit": cls.commit, "snapshot": cls.scan["snapshot"],
                "report_sha256": s.sha(raw), "scanned_at": cls.now-60,
                "status": "complete", "scope": "committed-source"})
        security = s.evaluate(cls.scan, {t: evidence/"security"/t for t in s.REQUIRED},
                              [], trust/"scanner.pem", cls.policy_template["keys"]["scanner"], OPENSSL, cls.now)
        if security["security_gate"] != "pass":
            raise AssertionError(security["blockers"])
        checks = []
        for check, passed in (("unit", 2), ("regression", 1)):
            log = b"synthetic test output\n"
            (evidence/"logs"/(check+".log")).write_bytes(log)
            checks.append({"id": check, "exit_code": 0, "passed": passed,
                           "failed": 0, "skipped": 0, "log_sha256": s.sha(log)})
        cls.audit_template = {"schema": 1, "policy_sha256": cls.pin, "commit": cls.commit,
                              "snapshot": cls.scan["snapshot"], "reviewed_at": cls.now-30,
                              "security_sha256": s.sha(s.canonical(security)),
                              "checks": checks, "verdict": "approved"}
        cls.sign(evidence, "audit", "reviewer", cls.audit_template)
        cls.auth_template = {"schema": 1, "policy_sha256": cls.pin, "commit": cls.commit,
                             "snapshot": cls.scan["snapshot"],
                             "audit_sha256": s.sha(s.canonical(cls.audit_template)),
                             "operation": cls.policy_template["operation"],
                             "issued_at": cls.now-10, "expires_at": cls.now+100,
                             "decision": "authorize"}
        cls.sign(evidence, "authorization", "owner", cls.auth_template)

    @classmethod
    def sign(cls, folder, name, role, obj):
        message = folder/(name+".json")
        message.write_bytes(s.canonical(obj))
        run(OPENSSL, "pkeyutl", "-sign", "-inkey", str(cls.keys[role][0]),
            "-rawin", "-in", str(message), "-out", str(folder/(name+".sig")))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=self.base)
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()/"case"
        shutil.copytree(self.fixture, self.work)
        self.trust = self.work/"trust"
        self.ev = self.work/"evidence"
        self.policy = self.trust/"policy.json"
        self.p = copy.deepcopy(self.policy_template)
        self.a = copy.deepcopy(self.audit_template)
        self.o = copy.deepcopy(self.auth_template)

    def gate(self, mode="guardian", pin=None, commit=None):
        return ag.evaluate(self.repo, commit or self.commit, self.policy, pin or self.pin,
                           self.ev, OPENSSL, self.now, mode)
    def update_audit(self, role="reviewer"):
        self.sign(self.ev, "audit", role, self.a)
    def update_owner(self, role="owner"):
        self.sign(self.ev, "authorization", role, self.o)
    def update_policy(self):
        self.policy.write_bytes(s.canonical(self.p))
        return s.sha(self.policy.read_bytes())

    def test_complete_chain(self):
        result = self.gate()
        self.assertEqual(result["guardian_gate"], "pass", result)
        self.assertEqual((result["requirements_verified"], result["checks_verified"]), (1, 2))

    def test_context_not_authorization(self):
        result = self.gate("context")
        self.assertEqual(result["security_gate"], "pass")
        self.assertEqual(result["guardian_gate"], "blocked")
        self.assertEqual(result["audit_gate"], "blocked")

    def test_audit_only(self):
        (self.ev/"authorization.sig").unlink()
        result = self.gate("audit")
        self.assertEqual(result["audit_gate"], "pass")
        self.assertEqual(result["guardian_gate"], "blocked")

    def test_missing_authorization(self):
        (self.ev/"authorization.sig").unlink()
        self.assertEqual(self.gate()["guardian_gate"], "blocked")

    def test_tampered_log(self):
        (self.ev/"logs/unit.log").write_bytes(b"replacement")
        self.assertEqual(self.gate("audit")["audit_gate"], "blocked")

    def test_missing_check(self):
        self.a["checks"].pop()
        self.update_audit()
        self.assertEqual(self.gate("audit")["audit_gate"], "blocked")

    def test_failed_check(self):
        self.a["checks"][0]["exit_code"] = 1
        self.update_audit()
        self.assertEqual(self.gate("audit")["audit_gate"], "blocked")

    def test_skipped_check(self):
        self.a["checks"][0]["skipped"] = 1
        self.update_audit()
        self.assertEqual(self.gate("audit")["audit_gate"], "blocked")

    def test_insufficient_tests(self):
        self.a["checks"][0]["passed"] = 1
        self.update_audit()
        self.assertEqual(self.gate("audit")["audit_gate"], "blocked")

    def test_duplicate_check(self):
        self.a["checks"].append(self.a["checks"][0])
        self.update_audit()
        self.assertEqual(self.gate("audit")["audit_gate"], "blocked")

    def test_stale_review(self):
        self.a["reviewed_at"] = self.now-ag.AUDIT_AGE-1
        self.update_audit()
        self.assertEqual(self.gate("audit")["audit_gate"], "blocked")

    def test_review_predates_scan(self):
        self.a["reviewed_at"] = self.now-61
        self.update_audit()
        self.assertEqual(self.gate("audit")["audit_gate"], "blocked")

    def test_changed_security_report(self):
        (self.ev/"security/gitleaks/report.json").write_bytes(b"[]\n")
        result = self.gate("audit")
        self.assertEqual(result["security_gate"], "blocked")
        self.assertEqual(result["audit_gate"], "blocked")

    def test_missing_scanner(self):
        shutil.rmtree(self.ev/"security/trivy")
        self.assertEqual(self.gate("audit")["audit_gate"], "blocked")

    def test_owner_wrong_target(self):
        self.o["operation"]["ref"] = "refs/heads/other"
        self.update_owner()
        self.assertEqual(self.gate()["guardian_gate"], "blocked")

    def test_owner_wrong_signer(self):
        self.update_owner("reviewer")
        self.assertEqual(self.gate()["guardian_gate"], "blocked")

    def test_reviewer_wrong_signer(self):
        self.update_audit("owner")
        self.assertEqual(self.gate("audit")["audit_gate"], "blocked")

    def test_expired_authorization(self):
        self.o["expires_at"] = self.now
        self.update_owner()
        self.assertEqual(self.gate()["guardian_gate"], "blocked")

    def test_excessive_authorization_duration(self):
        self.o["expires_at"] = self.now+ag.AUTH_AGE+1
        self.update_owner()
        self.assertEqual(self.gate()["guardian_gate"], "blocked")

    def test_authorization_predates_review(self):
        self.o["issued_at"] = self.now-40
        self.update_owner()
        self.assertEqual(self.gate()["guardian_gate"], "blocked")

    def test_owner_wrong_audit_digest(self):
        self.o["audit_sha256"] = "0"*64
        self.update_owner()
        self.assertEqual(self.gate()["guardian_gate"], "blocked")

    def test_untrusted_policy_pin(self):
        self.p["checks"][0]["minimum_passed"] = 1
        self.update_policy()
        with self.assertRaises(ag.Blocked):
            self.gate()

    def test_duplicate_role_keys(self):
        public = (self.trust/"reviewer.pem").read_bytes()
        (self.trust/"owner.pem").write_bytes(public)
        self.p["keys"]["owner"] = s.sha(public)
        pin = self.update_policy()
        with self.assertRaises(ag.Blocked):
            ag.load_policy(self.policy, pin)

    def test_same_der_different_pem_bytes(self):
        public = (self.trust/"reviewer.pem").read_bytes().replace(b"\n", b"\r\n")
        (self.trust/"owner.pem").write_bytes(public)
        self.p["keys"]["owner"] = s.sha(public)
        pin = self.update_policy()
        with self.assertRaises(ag.Blocked):
            ag.load_policy(self.policy, pin)

    def test_unmapped_requirement(self):
        self.p["requirements"][0]["checks"] = ["unknown"]
        with self.assertRaises(ag.Blocked):
            ag.load_policy(self.policy, self.update_policy())

    def test_unmapped_check(self):
        self.p["requirements"][0]["checks"] = ["unit"]
        with self.assertRaises(ag.Blocked):
            ag.load_policy(self.policy, self.update_policy())

    def test_unsafe_branch(self):
        self.p["operation"]["ref"] = "refs/heads/a/../b"
        with self.assertRaises(ag.Blocked):
            ag.load_policy(self.policy, self.update_policy())

    def test_expected_base_not_found(self):
        self.p["operation"]["expected_base"] = "0"*len(self.commit)
        with self.assertRaises(ag.Blocked):
            self.gate(pin=self.update_policy(), mode="context")

    def test_moving_ref_rejected(self):
        with self.assertRaises(ag.Blocked):
            self.gate(commit="HEAD")

    def test_wrong_source_binding(self):
        self.a["snapshot"] = "0"*64
        self.update_audit()
        self.assertEqual(self.gate("audit")["audit_gate"], "blocked")

    def test_unknown_policy_field(self):
        self.p["skip_security"] = True
        with self.assertRaises(ag.Blocked):
            ag.load_policy(self.policy, self.update_policy())

    def test_unsigned_policy_inside_repo_rejected(self):
        with self.assertRaises(ag.Blocked):
            ag.evaluate(self.repo, self.commit, self.repo/"policy.json", self.pin,
                        self.ev, OPENSSL, self.now)

    def test_cli_fails_closed(self):
        p = subprocess.run([os.sys.executable, str(script), "guardian",
            "--repo", str(self.repo), "--commit", self.commit, "--policy", str(self.policy),
            "--policy-sha256", "0"*64, "--evidence", str(self.ev), "--openssl", OPENSSL],
            capture_output=True)
        self.assertEqual(p.returncode, 2)
        self.assertEqual(json.loads(p.stdout)["guardian_gate"], "blocked")

if __name__ == "__main__":
    unittest.main(verbosity=2)
