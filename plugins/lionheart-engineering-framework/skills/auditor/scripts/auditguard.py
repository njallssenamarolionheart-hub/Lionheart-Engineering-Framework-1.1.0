#!/usr/bin/env python3
"""LEF AUDITOR/GUARDIAN: offline, signed engineering and release preflight."""
import argparse
import base64
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

VERSION = "1.4.0"
# Load trusted framework code, not code from the examined repository.
_path = Path(__file__).resolve().parents[2] / "sentinel/scripts/sentinel.py"
_spec = importlib.util.spec_from_file_location("lef_sentinel", _path)
sentinel = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sentinel)
Blocked = sentinel.Blocked
need = sentinel.need
canonical = sentinel.canonical
sha = sentinel.sha
parse = sentinel.parse
DIGEST = sentinel.DIGEST
IDENT = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")
SLUG = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}\Z")
BRANCH = re.compile(r"refs/heads/[A-Za-z0-9][A-Za-z0-9_./-]{0,150}\Z")
MAX_LOG = 8 * 1024 * 1024
MAX_CHECKS = 128
AUDIT_AGE = 7 * 86400
AUTH_AGE = 86400

def exact(obj, names):
    need(isinstance(obj, dict) and set(obj) == set(names.split()), "Invalid object schema")
    return obj

def ident(value):
    need(isinstance(value, str) and bool(IDENT.fullmatch(value)), "Invalid identifier")
    return value

def digest(value):
    need(isinstance(value, str) and bool(DIGEST.fullmatch(value)), "Invalid digest")
    return value

def integer(value, lo, hi):
    need(type(value) is int and lo <= value <= hi, "Invalid integer")
    return value

def bounded_list(value, limit=MAX_CHECKS):
    need(isinstance(value, list) and 0 < len(value) <= limit, "Invalid list size")
    return value

def file_at(directory, name, limit):
    # Do not follow symlinks or junctions out of operator-selected evidence folders.
    need(directory.is_dir() and directory.resolve() == directory.absolute(),
         "Unsafe evidence directory")
    path = directory / name
    need(path.resolve() == path.absolute() and path.is_file(), "Unsafe evidence file")
    return sentinel.read_bytes(path, limit)

def key_der(key):
    lines = key.strip().splitlines()
    need(len(lines) == 3 and lines[0] == b"-----BEGIN PUBLIC KEY-----" and
         lines[2] == b"-----END PUBLIC KEY-----", "Expected public key PEM")
    der = base64.b64decode(lines[1], validate=True)
    need(len(der) == 44 and der.startswith(bytes.fromhex("302a300506032b6570032100")),
         "Expected Ed25519 key")
    return der

def verify(raw, signature, key, openssl):
    need(len(signature) == 64, "Invalid signature size")
    key_der(key)
    with tempfile.TemporaryDirectory(prefix="lef-audit-verify-") as temp:
        t = Path(temp)
        for name, data in (("key", key), ("message", raw), ("signature", signature)):
            (t / name).write_bytes(data)
        p = subprocess.run([openssl, "pkeyutl", "-verify", "-pubin",
                            "-inkey", str(t/"key"), "-rawin", "-in", str(t/"message"),
                            "-sigfile", str(t/"signature")],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        need(p.returncode == 0, "Signature verification failed")

def load_policy(path, pin):
    raw = sentinel.read_bytes(path, 65536)
    need(sha(raw) == digest(pin), "Policy pin mismatch")
    p = exact(parse(raw), "schema keys requirements checks operation security_tools")
    need(type(p["schema"]) is int and p["schema"] == 1, "Unknown policy version")
    keys = exact(p["keys"], "reviewer owner scanner")
    keybytes = {}
    for role, value in keys.items():
        keybytes[role] = file_at(path.parent, role + ".pem", 8192)
        need(sha(keybytes[role]) == digest(value), "Key pin mismatch")
    need(len({key_der(k) for k in keybytes.values()}) == 3, "Signing roles must use distinct keys")
    checks = {}
    for row in bounded_list(p["checks"]):
        row = exact(row, "id minimum_passed")
        name = ident(row["id"])
        need(name not in checks, "Duplicate check")
        checks[name] = integer(row["minimum_passed"], 1, 1000000)
    requirements = {}
    covered = set()
    for row in bounded_list(p["requirements"]):
        row = exact(row, "id checks")
        name = ident(row["id"])
        need(name not in requirements, "Duplicate requirement")
        refs = [ident(x) for x in bounded_list(row["checks"])]
        need(len(refs) == len(set(refs)) and set(refs) <= set(checks), "Unknown or duplicate check")
        requirements[name] = refs
        covered.update(refs)
    need(covered == set(checks), "All checks must trace to requirements")
    op = exact(p["operation"], "action repository ref expected_base")
    need(op["action"] in ("publish-source", "merge", "deploy"), "Unsupported operation")
    need(isinstance(op["repository"], str) and bool(SLUG.fullmatch(op["repository"])) and
         all(part not in (".", "..") for part in op["repository"].split("/")), "Invalid repository")
    ref = op["ref"]
    need(isinstance(ref, str) and bool(BRANCH.fullmatch(ref)) and
         not any(x in ref for x in ("..", "//", "@{")) and
         all(not x.startswith(".") and not x.endswith((".", ".lock")) for x in ref.split("/")),
         "Invalid target ref")
    need(isinstance(op["expected_base"], str) and bool(sentinel.HEX.fullmatch(op["expected_base"])),
         "Invalid expected base")
    tools = p["security_tools"]
    need(isinstance(tools, list) and len(tools) <= len(sentinel.TOOLS) and
         all(isinstance(x, str) and x in sentinel.TOOLS for x in tools) and
         len(tools) == len(set(tools)), "Invalid security tool policy")
    return p, keybytes, checks, requirements

def security_context(repo, commit, policy, policy_path, evidence, openssl, now):
    scan = sentinel.inspect(repo, commit)
    supplied = {}
    security = evidence / "security"
    for tool in sorted(sentinel.REQUIRED | set(policy["security_tools"])):
        folder = security / tool
        if folder.exists():
            need(folder.resolve() == folder.absolute() and folder.is_dir(), "Unsafe scanner folder")
            for filename, limit in (("manifest.json", 16384), ("report.json", sentinel.MAX_REPORT),
                                    ("manifest.sig", 1024)):
                file_at(folder, filename, limit)
            supplied[tool] = folder
    result = sentinel.evaluate(scan, supplied, policy["security_tools"],
                               policy_path.parent / "scanner.pem", policy["keys"]["scanner"],
                               openssl, now)
    return scan, result

def signed_json(directory, name, key, openssl):
    raw = file_at(directory, name + ".json", 65536)
    sig = file_at(directory, name + ".sig", 1024)
    verify(raw, sig, key, openssl)
    return parse(raw), sha(raw)

def binding(obj, pin, scan):
    need(obj["policy_sha256"] == pin and obj["commit"] == scan["commit"] and
         obj["snapshot"] == scan["snapshot"], "Evidence bound to a different candidate or policy")

def audit_review(directory, keys, openssl, pin, scan, security, checks, requirements, now):
    a, audit_digest = signed_json(directory, "audit", keys["reviewer"], openssl)
    exact(a, "schema policy_sha256 commit snapshot reviewed_at security_sha256 checks verdict")
    need(type(a["schema"]) is int and a["schema"] == 1 and a["verdict"] == "approved",
         "Reviewer did not approve")
    binding(a, pin, scan)
    reviewed = integer(a["reviewed_at"], 0, 2**63 - 1)
    need(0 <= now - reviewed <= AUDIT_AGE, "Stale review")
    need(all(x["scanned_at"] <= reviewed for x in security["evidence"]), "Review predates scanner evidence")
    need(a["security_sha256"] == sha(canonical(security)), "Security evidence changed")
    need(security["security_gate"] == "pass", "Security gate blocked")
    seen = set()
    for row in bounded_list(a["checks"]):
        exact(row, "id exit_code passed failed skipped log_sha256")
        check = ident(row["id"])
        need(check in checks and check not in seen, "Unknown or duplicate test evidence")
        seen.add(check)
        need(integer(row["exit_code"], -2147483648, 2147483647) == 0, "Test exit not zero")
        need(integer(row["passed"], 0, 1000000) >= checks[check], "Insufficient passing tests")
        need(integer(row["failed"], 0, 1000000) == 0 and
             integer(row["skipped"], 0, 1000000) == 0, "Failed or skipped test")
        log = file_at(directory / "logs", check + ".log", MAX_LOG)
        need(bool(log) and sha(log) == digest(row["log_sha256"]), "Missing or changed test log")
    need(seen == set(checks), "Missing required test evidence")
    return audit_digest, len(requirements), len(seen), reviewed

def authorize(directory, key, openssl, pin, scan, audit_digest, operation, now, reviewed):
    a, _ = signed_json(directory, "authorization", key, openssl)
    exact(a, "schema policy_sha256 commit snapshot audit_sha256 operation issued_at expires_at decision")
    need(type(a["schema"]) is int and a["schema"] == 1 and a["decision"] == "authorize",
         "Owner did not authorize")
    binding(a, pin, scan)
    need(a["audit_sha256"] == audit_digest and a["operation"] == operation,
         "Authorization does not match audit and exact operation")
    start = integer(a["issued_at"], 0, 2**63 - 1)
    end = integer(a["expires_at"], 0, 2**63 - 1)
    need(reviewed <= start <= now < end and 0 < end - start <= AUTH_AGE, "Expired or invalid authorization")

def evaluate(repo, commit, policy_path, pin, evidence, openssl="openssl", now=None, mode="guardian"):
    now = int(time.time()) if now is None else now
    need(isinstance(commit, str) and bool(sentinel.HEX.fullmatch(commit)), "Full commit ID required")
    repo, policy_path, evidence = repo.resolve(strict=True), policy_path.absolute(), evidence.absolute()
    need(policy_path.resolve() == policy_path and evidence.resolve() == evidence,
         "Use real operator-controlled paths")
    need(not policy_path.is_relative_to(repo) and not evidence.is_relative_to(repo),
         "Trust policy and evidence must be outside the examined source tree")
    policy, keys, checks, requirements = load_policy(policy_path, pin)
    if policy["operation"]["action"] in ("publish-source", "merge"):
        sentinel.git(repo, "merge-base", "--is-ancestor", policy["operation"]["expected_base"], commit)
    scan, security = security_context(repo, commit, policy, policy_path, evidence, openssl, now)
    out = {"version": VERSION, "commit": scan["commit"], "snapshot": scan["snapshot"],
           "policy_sha256": pin, "security_sha256": sha(canonical(security)),
           "security_gate": security["security_gate"], "security_blockers": security["blockers"],
           "audit_gate": "blocked", "guardian_gate": "blocked",
           "requirements_total": len(requirements), "requirements_verified": 0,
           "checks_total": len(checks), "checks_verified": 0,
           "operation": policy["operation"], "blockers": [],
           "scope": "offline preflight only; no branch mutation, deployment, or replay prevention"}
    if mode == "context":
        out["blockers"].append("No signed audit or owner authorization verified")
        return out
    try:
        audit_digest, req_count, check_count, reviewed = audit_review(
            evidence, keys, openssl, pin, scan, security, checks, requirements, now)
        out.update(audit_gate="pass", audit_sha256=audit_digest,
                   requirements_verified=req_count, checks_verified=check_count)
    except (Blocked, OSError, ValueError, TypeError, KeyError, AttributeError,
            RecursionError, OverflowError, subprocess.SubprocessError):
        out["blockers"].append("Audit rejected: missing, stale, invalid, insufficient or changed evidence")
        return out
    if mode == "audit":
        out["blockers"].append("Owner authorization not verified")
        return out
    try:
        authorize(evidence, keys["owner"], openssl, pin, scan, audit_digest, policy["operation"], now, reviewed)
        # Re-check policy and public-key files, and the scanner's signed evidence,
        # so a concurrent replacement cannot silently leave a stale decision.
        load_policy(policy_path, pin)
        final_scan, final_security = security_context(repo, commit, policy, policy_path, evidence, openssl, now)
        need(final_scan["snapshot"] == scan["snapshot"] and
             sha(canonical(final_security)) == out["security_sha256"], "Candidate evidence changed")
        final_digest, _, _, final_reviewed = audit_review(evidence, keys, openssl, pin, final_scan,
                                           final_security, checks, requirements, now)
        need(final_digest == audit_digest and final_reviewed == reviewed, "Review changed")
        authorize(evidence, keys["owner"], openssl, pin, scan, audit_digest, policy["operation"], now, reviewed)
        out["guardian_gate"] = "pass"
    except (Blocked, OSError, ValueError, TypeError, KeyError, AttributeError,
            RecursionError, OverflowError, subprocess.SubprocessError):
        out["blockers"].append("Owner authorization rejected or candidate evidence changed")
    return out

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=("context", "audit", "guardian"))
    p.add_argument("--repo", type=Path, required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--policy", type=Path, required=True)
    p.add_argument("--policy-sha256", required=True)
    p.add_argument("--evidence", type=Path, required=True)
    p.add_argument("--openssl", default="openssl")
    a = p.parse_args(argv)
    try:
        out = evaluate(a.repo, a.commit, a.policy, a.policy_sha256, a.evidence,
                       a.openssl, mode=a.command)
    except (Blocked, OSError, ValueError, TypeError, KeyError, AttributeError,
            RecursionError, OverflowError, subprocess.SubprocessError):
        out = {"version": VERSION, "audit_gate": "blocked", "guardian_gate": "blocked",
               "blockers": ["Invalid input, trust policy, path, Git object or signature evidence"]}
    print(json.dumps(out, sort_keys=True, indent=2))
    field = {"context": "security_gate", "audit": "audit_gate", "guardian": "guardian_gate"}[a.command]
    return 0 if out.get(field) == "pass" else 2

if __name__ == "__main__":
    sys.exit(main())
