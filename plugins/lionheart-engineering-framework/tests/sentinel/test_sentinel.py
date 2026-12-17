"""SENTINEL offline tests. All repositories, tokens and signing keys are synthetic."""
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "skills/sentinel/scripts/sentinel.py"
spec = importlib.util.spec_from_file_location("sentinel", SCRIPT)
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)
OPENSSL = os.environ.get("LEF_TEST_OPENSSL") or shutil.which("openssl")

def cmd(*args, cwd=None):
    return subprocess.check_output(list(args), cwd=cwd, stderr=subprocess.DEVNULL)

class SentinelTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        cmd("git", "init", "-q", cwd=self.repo)
        cmd("git", "config", "user.name", "Synthetic", cwd=self.repo)
        cmd("git", "config", "user.email", "synthetic@example.invalid", cwd=self.repo)
        self.commit("app.py", "print('hello')\n")

    def commit(self, path, text):
        dest = self.repo / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(text, bytes):
            dest.write_bytes(text)
        else:
            dest.write_text(text, encoding="utf-8")
        cmd("git", "add", "--", path, cwd=self.repo)
        cmd("git", "-c", "commit.gpgsign=false", "commit", "-qm", "fixture", cwd=self.repo)
        return s.commit_id(self.repo, "HEAD")

    def scan(self):
        return s.inspect(self.repo, "HEAD")

    def clean_reports(self):
        return {
            "gitleaks": [],
            "semgrep": {"errors": [], "results": []},
            "trivy": {"SchemaVersion": 2, "Results": [{"Target": "app.py", "Vulnerabilities": []}]},
            "syft": {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []},
        }

    def sign(self, folder, manifest):
        (folder / "manifest.json").write_bytes(s.canonical(manifest))
        cmd(OPENSSL, "pkeyutl", "-sign", "-inkey", str(self.private), "-rawin",
            "-in", str(folder / "manifest.json"), "-out", str(folder / "manifest.sig"))

    def keypair(self):
        if not OPENSSL:
            self.skipTest("OpenSSL unavailable")
        self.private, self.public = self.base / "private.pem", self.base / "public.pem"
        cmd(OPENSSL, "genpkey", "-algorithm", "ED25519", "-out", str(self.private))
        cmd(OPENSSL, "pkey", "-in", str(self.private), "-pubout", "-out", str(self.public))
        self.key_digest = s.sha(self.public.read_bytes())

    def bundle(self, tool, report, scan=None, **overrides):
        scan = scan or self.scan()
        folder = self.base / tool
        folder.mkdir(exist_ok=True)
        raw = s.canonical(report)
        (folder / "report.json").write_bytes(raw)
        m = {"schema": 1, "tool": tool, "tool_version": "fixture-1", "commit": scan["commit"],
             "snapshot": scan["snapshot"], "report_sha256": s.sha(raw),
             "scanned_at": int(time.time()), "status": "complete", "scope": "committed-source"}
        m.update(overrides)
        self.sign(folder, m)
        return folder

    def signed_result(self, scan, reports, **kwargs):
        return s.evaluate(scan, reports, [], self.public, self.key_digest, OPENSSL, **kwargs)

    def test_clean_native_pass_but_full_gate_blocked(self):
        a = s.evaluate(self.scan(), {}, [])
        self.assertEqual(a["native_gate"], "pass")
        self.assertEqual(a["security_gate"], "blocked")
        self.assertEqual(len(a["blockers"]), 4)

    def test_secret_detected_and_redacted(self):
        token = "gh" + "p_" + "a" * 36
        self.commit("config.txt", token)
        a = s.evaluate(self.scan(), {}, [])
        self.assertEqual(a["native_gate"], "blocked")
        self.assertEqual(a["counts"]["high"], 1)
        self.assertNotIn(token, json.dumps(a))

    def test_python_risky_calls(self):
        self.commit("risky.py", "import subprocess\nsubprocess.run('x', shell=True)\nf(verify=False)\n")
        a = s.evaluate(self.scan(), {}, [])
        self.assertEqual(a["counts"]["medium"], 1)
        self.assertEqual(a["counts"]["high"], 1)

    def test_uncommitted_contents_excluded(self):
        before = self.scan()
        (self.repo / "app.py").write_text("f(verify=False)")
        (self.repo / "untracked.py").write_text("f(verify=False)")
        self.assertEqual(self.scan()["snapshot"], before["snapshot"])

    def test_old_commit_reproducible(self):
        a = self.scan()
        self.commit("other.py", "print(2)")
        self.assertEqual(s.inspect(self.repo, a["commit"])["snapshot"], a["snapshot"])
        self.assertNotEqual(self.scan()["snapshot"], a["snapshot"])

    def test_bad_ref_rejected(self):
        with self.assertRaises(s.Blocked):
            s.inspect(self.repo, "--help")

    def test_large_file_blocks(self):
        self.commit("large.bin", b"z" * (s.MAX_FILE + 1))
        self.assertEqual(s.evaluate(self.scan(), {}, [])["native_gate"], "blocked")

    def test_archive_blocks(self):
        self.commit("package.zip", b"synthetic")
        self.assertEqual(self.scan()["coverage_gaps"][0]["reason"], "nested archive not analyzed")

    def test_invalid_python_blocks(self):
        self.commit("bad.py", "def broken(\n")
        self.assertEqual(s.evaluate(self.scan(), {}, [])["native_gate"], "blocked")

    def test_git_symlink_not_followed(self):
        data = b"../outside.txt"
        blob = subprocess.check_output(
            ["git", "hash-object", "-w", "--stdin"], input=data, cwd=self.repo).decode().strip()
        cmd("git", "update-index", "--add", "--cacheinfo", "120000," + blob + ",link", cwd=self.repo)
        cmd("git", "-c", "commit.gpgsign=false", "commit", "-qm", "symlink", cwd=self.repo)
        self.assertEqual(self.scan()["coverage_gaps"][0]["reason"], "non-regular Git entry")

    def test_manifest_inventory(self):
        self.commit("package-lock.json", "{}")
        self.assertIn("package-lock.json", self.scan()["dependency_manifests"])

    def test_path_restrictions(self):
        for p in ("../outside", "a/../b", "/abs", "C:/x", "a\\b", ".git/config", "a\nb"):
            self.assertFalse(s.safe_path(p), p)

    def test_duplicate_json_fields(self):
        with self.assertRaises(s.Blocked):
            s.parse(b'{"x":1,"x":2}')

    def test_nonfinite_json(self):
        with self.assertRaises(s.Blocked):
            s.parse(b'{"x":NaN}')

    def test_gitleaks_redacts_messages(self):
        rows, _ = s.normalize("gitleaks", [{"RuleID": "synthetic", "File": "app.py", "StartLine": 2,
                                            "Secret": "do-not-output", "Match": "do-not-output"}], {"app.py"})
        self.assertEqual(rows[0]["severity"], "high")
        self.assertNotIn("do-not-output", json.dumps(rows))

    def test_semgrep_errors_block(self):
        with self.assertRaises(s.Blocked):
            s.normalize("semgrep", {"errors": [{"message": "private"}], "results": []}, set())

    def test_unknown_severity_conservative(self):
        rows, _ = s.normalize("semgrep", {"errors": [], "results": [
            {"check_id": "rule", "extra": {"severity": "unexpected"}, "path": "/private/file", "start": {"line": 4}}]}, set())
        self.assertEqual(rows[0]["severity"], "high")
        self.assertEqual(rows[0]["path"], "<external>")

    def test_trivy_vulnerability(self):
        rows, _ = s.normalize("trivy", {"SchemaVersion": 2, "Results": [
            {"Target": "app.py", "Vulnerabilities": [{"VulnerabilityID": "CVE-2025-12345", "Severity": "CRITICAL"}]}]}, {"app.py"})
        self.assertEqual(rows[0]["rule"], "CVE-2025-12345")
        self.assertEqual(rows[0]["severity"], "critical")

    def test_osv_vulnerability(self):
        rows, _ = s.normalize("osv", {"results": [{"packages": [
            {"vulnerabilities": [{"id": "CVE-2025-12345"}]}]}]}, set())
        self.assertEqual(rows[0]["severity"], "high")

    def test_bandit(self):
        rows, _ = s.normalize("bandit", {"errors": [], "results": [
            {"test_id": "B101", "issue_severity": "LOW", "filename": "app.py", "line_number": 1}]}, {"app.py"})
        self.assertEqual(rows[0]["severity"], "low")

    def test_syft_inventory(self):
        rows, count = s.normalize("syft", {"bomFormat": "CycloneDX", "specVersion": "1.6",
                                         "components": [{"name": "synthetic"}]}, set())
        self.assertEqual((rows, count), ([], 1))

    def test_syft_schema_reject(self):
        with self.assertRaises(s.Blocked):
            s.normalize("syft", {"components": []}, set())

    def test_signed_full_gate(self):
        self.keypair()
        scan = self.scan()
        bundles = {t: self.bundle(t, r, scan) for t, r in self.clean_reports().items()}
        a = self.signed_result(scan, bundles)
        self.assertEqual(a["security_gate"], "pass", a["blockers"])
        self.assertEqual(len(a["evidence"]), 4)

    def test_bad_signature(self):
        self.keypair()
        scan = self.scan()
        folder = self.bundle("gitleaks", [], scan)
        (folder / "manifest.sig").write_bytes(b"invalid")
        self.assertFalse(self.signed_result(scan, {"gitleaks": folder})["evidence"])

    def test_report_changed(self):
        self.keypair()
        scan = self.scan()
        folder = self.bundle("gitleaks", [], scan)
        (folder / "report.json").write_bytes(b"[]\n")
        self.assertFalse(self.signed_result(scan, {"gitleaks": folder})["evidence"])

    def test_stale_commit(self):
        self.keypair()
        folder = self.bundle("gitleaks", [])
        self.commit("new.py", "print('changed')")
        self.assertFalse(self.signed_result(self.scan(), {"gitleaks": folder})["evidence"])

    def test_expired_report(self):
        self.keypair()
        scan = self.scan()
        folder = self.bundle("gitleaks", [], scan, scanned_at=int(time.time()) - s.MAX_AGE - 1)
        self.assertFalse(self.signed_result(scan, {"gitleaks": folder})["evidence"])

    def test_future_report(self):
        self.keypair()
        scan = self.scan()
        folder = self.bundle("gitleaks", [], scan, scanned_at=int(time.time()) + 500)
        self.assertFalse(self.signed_result(scan, {"gitleaks": folder})["evidence"])

    def test_wrong_key_fingerprint(self):
        self.keypair()
        scan = self.scan()
        folder = self.bundle("gitleaks", [], scan)
        a = s.evaluate(scan, {"gitleaks": folder}, [], self.public, "0"*64, OPENSSL)
        self.assertFalse(a["evidence"])

    def test_incomplete_attestation(self):
        self.keypair()
        scan = self.scan()
        folder = self.bundle("gitleaks", [], scan, status="partial")
        self.assertFalse(self.signed_result(scan, {"gitleaks": folder})["evidence"])

    def test_additional_required_tool(self):
        self.keypair()
        scan = self.scan()
        bundles = {t: self.bundle(t, r, scan) for t, r in self.clean_reports().items()}
        a = s.evaluate(scan, bundles, ["bandit"], self.public, self.key_digest, OPENSSL)
        self.assertEqual(a["security_gate"], "blocked")
        self.assertIn("bandit: current signed evidence required", a["blockers"])

    def test_signed_high_finding_blocks(self):
        self.keypair()
        scan = self.scan()
        reports = self.clean_reports()
        reports["gitleaks"] = [{"RuleID": "test", "File": "app.py", "StartLine": 1}]
        bundles = {t: self.bundle(t, r, scan) for t, r in reports.items()}
        self.assertEqual(self.signed_result(scan, bundles)["security_gate"], "blocked")

    def test_cli_gate_exit_2(self):
        result = subprocess.run([os.sys.executable, str(SCRIPT), "gate", "--repo", str(self.repo)],
                                capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["security_gate"], "blocked")

    def test_cli_scan_exit_0(self):
        result = subprocess.run([os.sys.executable, str(SCRIPT), "scan", "--repo", str(self.repo)],
                                capture_output=True)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["native_gate"], "pass")

if __name__ == "__main__":
    unittest.main(verbosity=2)
