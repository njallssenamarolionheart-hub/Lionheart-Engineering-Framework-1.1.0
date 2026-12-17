#!/usr/bin/env python3
"""SENTINEL: bounded, read-only security evidence for committed Git source."""
import argparse
import ast
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

VERSION = "1.3.0"
MAX_FILE = 2 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_REPORT = 16 * 1024 * 1024
MAX_FILES = 10000
MAX_FINDINGS = 10000
MAX_AGE = 7 * 86400
TOOLS = frozenset(("gitleaks", "semgrep", "trivy", "syft", "osv", "bandit"))
REQUIRED = frozenset(("gitleaks", "semgrep", "trivy", "syft"))
HEX = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
DIGEST = re.compile(r"^[0-9a-f]{64}$")
SECRETS = (
    ("private-key", re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")),
    ("github-token", re.compile(rb"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("aws-access-key", re.compile(rb"(?:AKIA|ASIA)[A-Z0-9]{16}")),
    ("api-token", re.compile(rb"(?:sk-(?:proj-)?[A-Za-z0-9_-]{32,}|xox[baprs]-[A-Za-z0-9-]{20,})")),
)
MANIFESTS = frozenset(("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml",
    "yarn.lock", "poetry.lock", "uv.lock", "Pipfile.lock", "requirements.txt",
    "pyproject.toml", "go.mod", "go.sum", "Cargo.lock", "Gemfile.lock",
    "composer.lock", "pom.xml", "packages.lock.json"))
ARCHIVES = (".zip", ".tar", ".tgz", ".gz", ".7z", ".rar", ".whl", ".jar")
LEVELS = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium",
          "MODERATE": "medium", "LOW": "low", "INFO": "info",
          "INFORMATIONAL": "info", "ERROR": "high", "WARNING": "medium"}

class Blocked(Exception):
    pass

def need(condition, message):
    if not condition:
        raise Blocked(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()

def safe_path(path):
    return (isinstance(path, str) and 0 < len(path) <= 1024 and
            not any(ord(c) < 32 or ord(c) == 127 for c in path) and
            not any(c in path for c in ("\\", ":", "\x00")) and
            all(part not in ("", ".", "..", ".git") for part in path.split("/")) and
            not any(rx.search(path.encode("utf-8")) for _, rx in SECRETS))

def git(root, *args, data=None):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0",
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_OPTIONAL_LOCKS="0")
    with tempfile.TemporaryFile() as out:
        p = subprocess.run(["git", "--no-replace-objects", "-C", str(root), *args],
                           input=data, stdout=out, stderr=subprocess.DEVNULL,
                           timeout=90, env=env)
        need(p.returncode == 0, "Git object read failed")
        need(out.tell() <= MAX_TOTAL + 4 * 1024 * 1024, "Git output limit exceeded")
        out.seek(0)
        return out.read()

def commit_id(root, ref):
    need(ref == "HEAD" or bool(HEX.fullmatch(ref)), "Use HEAD or a full commit ID")
    value = git(root, "rev-parse", "--verify", ref + "^{commit}").decode().strip()
    need(bool(HEX.fullmatch(value)), "Invalid Git commit")
    return value

def findings_for_python(path, data):
    try:
        tree = ast.parse(data, filename="<source>")
    except (SyntaxError, ValueError, RecursionError):
        return [], "Python syntax not analyzed"
    result = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = node.func.id if isinstance(node.func, ast.Name) else (
            node.func.attr if isinstance(node.func, ast.Attribute) else "")
        if name in ("eval", "exec", "loads", "load") and (
            name in ("eval", "exec") or (
                isinstance(node.func, ast.Attribute) and
                isinstance(node.func.value, ast.Name) and node.func.value.id == "pickle")):
            result.append(finding("native", "dynamic-execution", "medium", path, node.lineno))
        for kw in node.keywords:
            if isinstance(kw.value, ast.Constant):
                if kw.arg == "shell" and kw.value.value is True:
                    result.append(finding("native", "shell-execution", "medium", path, node.lineno))
                if kw.arg == "verify" and kw.value.value is False:
                    result.append(finding("native", "tls-verification-disabled", "high", path, node.lineno))
    return result, None

def finding(tool, rule, severity, path="<external>", line=0):
    line = line if type(line) is int and 0 < line < 100000000 else 0
    return {"tool": tool, "rule": rule, "severity": severity, "path": path, "line": line,
            "fingerprint": sha(canonical([tool, rule, path, line]))}

def inspect(root, ref):
    top = Path(os.fsdecode(git(root, "rev-parse", "--show-toplevel")).strip()).resolve()
    need(top == root.resolve(), "Select the exact repository root")
    commit = commit_id(root, ref)
    raw = git(root, "ls-tree", "-r", "-l", "-z", commit)
    entries = raw.split(b"\0")
    need(len(entries) <= MAX_FILES + 1, "File count limit exceeded")
    meta, findings, gaps, manifests = [], [], [], []
    total, binary = 0, 0
    for entry in entries:
        if not entry:
            continue
        header, pathraw = entry.split(b"\t", 1)
        mode, typ, oid, size = header.decode("ascii").split()
        path = pathraw.decode("utf-8")
        need(safe_path(path), "Unsafe or sensitive repository path")
        if mode not in ("100644", "100755") or typ != "blob":
            gaps.append({"path": path, "reason": "non-regular Git entry"})
            continue
        need(bool(HEX.fullmatch(oid)), "Invalid Git object ID")
        size = int(size)
        if not 0 <= size <= MAX_FILE:
            gaps.append({"path": path, "reason": "file exceeds scan size limit"})
            continue
        total += size
        need(total <= MAX_TOTAL, "Repository byte budget exceeded")
        meta.append((path, mode, oid, size))
    objects = git(root, "cat-file", "--batch", data=b"".join(
        oid.encode("ascii") + b"\n" for _, _, oid, _ in meta))
    pos = 0
    entries = []
    for path, mode, oid, size in meta:
        end = objects.find(b"\n", pos)
        need(end >= pos, "Incomplete Git object stream")
        need(objects[pos:end].decode("ascii") == f"{oid} blob {size}", "Unexpected Git object header")
        pos = end + 1
        data = objects[pos:pos + size]
        pos += size
        need(len(data) == size and objects[pos:pos+1] == b"\n", "Incomplete Git object")
        pos += 1
        object_bytes = f"blob {size}\0".encode() + data
        actual_oid = (hashlib.sha1(object_bytes) if len(oid) == 40 else hashlib.sha256(object_bytes)).hexdigest()
        need(actual_oid == oid, "Git object content hash mismatch")
        entries.append([path, mode, sha(data)])
        for rule, rx in SECRETS:
            for match in rx.finditer(data):
                findings.append(finding("native", rule, "high", path, data.count(b"\n", 0, match.start()) + 1))
                need(len(findings) <= MAX_FINDINGS, "Finding count limit exceeded")
        if Path(path).name in MANIFESTS:
            manifests.append(path)
        if path.lower().endswith(ARCHIVES):
            gaps.append({"path": path, "reason": "nested archive not analyzed"})
        if path.lower().endswith(".py"):
            rows, reason = findings_for_python(path, data)
            findings.extend(rows)
            if reason:
                gaps.append({"path": path, "reason": reason})
        elif b"\0" in data:
            binary += 1
        need(len(findings) <= MAX_FINDINGS, "Finding count limit exceeded")
    need(pos == len(objects), "Unexpected trailing Git object data")
    need(commit_id(root, ref) == commit, "Selected commit changed during scan")
    return {"commit": commit, "snapshot": sha(canonical([commit, sorted(entries), gaps])),
            "files_scanned": len(meta), "bytes_scanned": total,
            "binary_files_pattern_only": binary, "dependency_manifests": sorted(manifests),
            "coverage_gaps": gaps, "findings": findings, "paths": {x[0] for x in entries}}

def pairs(items):
    result = {}
    for key, val in items:
        need(key not in result, "Duplicate JSON field")
        result[key] = val
    return result

def read_bytes(path, limit):
    need(path.is_file() and not path.is_symlink(), "Missing or unsafe evidence file")
    with path.open("rb") as f:
        data = f.read(limit + 1)
    need(len(data) <= limit, "Evidence size limit exceeded")
    return data

def parse(data):
    def reject_constant(_):
        raise Blocked("Invalid JSON constant")
    return json.loads(data, object_pairs_hook=pairs, parse_constant=reject_constant)

def rows(value):
    need(isinstance(value, list) and len(value) <= MAX_FINDINGS, "Invalid report list")
    need(all(isinstance(item, dict) for item in value), "Invalid report item")
    return value

def rule_id(value):
    # Never emit arbitrary scanner strings, messages, snippets or secrets.
    need(isinstance(value, str) and 0 < len(value) <= 4096, "Invalid report rule")
    if re.fullmatch(r"(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9-]{14}|OSV-\d{4}-\d+)", value):
        return value
    return "rule-" + sha(value.encode())[:20]

def normalize(tool, report, paths):
    out, inventory = [], None
    def add(rule, level, path=None, line=0):
        need(len(out) < MAX_FINDINGS, "Finding count limit exceeded")
        out.append(finding(tool, rule_id(rule), LEVELS.get(str(level).upper(), "high"),
                           path if isinstance(path, str) and path in paths else "<external>", line))
    if tool == "gitleaks":
        for x in rows(report):
            add(x["RuleID"], "HIGH", x.get("File"), x.get("StartLine"))
    elif tool in ("semgrep", "bandit"):
        need(isinstance(report, dict) and report.get("errors") == [], "Scanner reported errors or missing error status")
        for x in rows(report["results"]):
            if tool == "semgrep":
                add(x["check_id"], x["extra"]["severity"], x.get("path"), x["start"]["line"])
            else:
                add(x["test_id"], x["issue_severity"], x.get("filename"), x.get("line_number"))
    elif tool == "trivy":
        need(isinstance(report, dict) and type(report.get("SchemaVersion")) is int, "Invalid Trivy schema")
        for target in rows(report["Results"]):
            for key, ident in (("Vulnerabilities", "VulnerabilityID"), ("Secrets", "RuleID"),
                               ("Misconfigurations", "ID")):
                for x in rows([] if target.get(key) is None else target[key]):
                    add(x[ident], x.get("Severity", "HIGH"), target.get("Target"))
    elif tool == "osv":
        need(isinstance(report, dict), "Invalid OSV schema")
        for target in rows(report["results"]):
            for package in rows(target["packages"]):
                for x in rows([] if package.get("vulnerabilities") is None else package["vulnerabilities"]):
                    add(x["id"], "HIGH", target.get("source", {}).get("path"))
    elif tool == "syft":
        need(isinstance(report, dict) and report.get("bomFormat") == "CycloneDX" and
             isinstance(report.get("specVersion"), str), "Expected CycloneDX JSON SBOM")
        inventory = len(rows(report["components"]))
    else:
        raise Blocked("Unknown scanner")
    return out, inventory

def evidence(tool, directory, scan, trusted_key, key_digest, openssl, now):
    manifest_raw = read_bytes(directory / "manifest.json", 16384)
    report_raw = read_bytes(directory / "report.json", MAX_REPORT)
    signature = read_bytes(directory / "manifest.sig", 1024)
    m = parse(manifest_raw)
    need(isinstance(m, dict) and set(m) == {"schema", "tool", "tool_version", "commit",
         "snapshot", "report_sha256", "scanned_at", "status", "scope"}, "Invalid manifest schema")
    need(type(m["schema"]) is int and m["schema"] == 1 and m["tool"] == tool and
         m["status"] == "complete" and m["scope"] == "committed-source",
         "Incomplete or mismatched scanner attestation")
    need(isinstance(m["tool_version"], str) and 0 < len(m["tool_version"]) <= 128, "Missing tool version")
    need(m["commit"] == scan["commit"] and m["snapshot"] == scan["snapshot"], "Stale scanner evidence")
    need(m["report_sha256"] == sha(report_raw), "Scanner report digest mismatch")
    need(type(m["scanned_at"]) is int and 0 <= now - m["scanned_at"] <= MAX_AGE, "Expired or future evidence")
    need(trusted_key is not None and key_digest is not None and bool(DIGEST.fullmatch(key_digest)),
         "Independent trusted key and fingerprint required")
    key = read_bytes(trusted_key, 8192)
    need(sha(key) == key_digest, "Trusted key fingerprint mismatch")
    lines = key.strip().splitlines()
    need(len(lines) == 3 and lines[0] == b"-----BEGIN PUBLIC KEY-----" and
         lines[2] == b"-----END PUBLIC KEY-----", "Expected Ed25519 public key PEM")
    der = base64.b64decode(lines[1], validate=True)
    need(len(der) == 44 and der.startswith(bytes.fromhex("302a300506032b6570032100")),
         "Expected Ed25519 public key")
    # Verify the exact bytes just read; do not reopen mutable input files.
    with tempfile.TemporaryDirectory(prefix="lef-sentinel-") as temp:
        t = Path(temp)
        for name, data in (("key", key), ("message", manifest_raw), ("signature", signature)):
            (t / name).write_bytes(data)
        p = subprocess.run([openssl, "pkeyutl", "-verify", "-pubin", "-inkey", str(t/"key"),
                            "-rawin", "-in", str(t/"message"), "-sigfile", str(t/"signature")],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        need(p.returncode == 0, "Invalid independent evidence signature")
    findings, count = normalize(tool, parse(report_raw), scan["paths"])
    return {"tool": tool, "status": "signed", "report_sha256": sha(report_raw),
            "signer_sha256": key_digest, "scanned_at": m["scanned_at"],
            "inventory_components": count}, findings

def evaluate(scan, supplied, required, key=None, key_digest=None, openssl="openssl", now=None):
    required = REQUIRED | set(required)
    now = int(time.time()) if now is None else now
    blockers = []
    evidence_rows = []
    findings = list(scan["findings"])
    for tool, directory in sorted(supplied.items()):
        try:
            row, extra = evidence(tool, directory, scan, key, key_digest, openssl, now)
            evidence_rows.append(row)
            findings.extend(extra)
        except (Blocked, OSError, ValueError, TypeError, KeyError, AttributeError,
                OverflowError, RecursionError, subprocess.SubprocessError):
            blockers.append(tool + ": evidence missing, invalid, incomplete, stale or unverifiable")
    signed = {x["tool"] for x in evidence_rows}
    blockers.extend(tool + ": current signed evidence required" for tool in sorted(required - signed))
    unique = {x["fingerprint"]: x for x in findings}
    # Do not let a lower severity duplicate overwrite a higher one.
    ranking = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    for x in findings:
        if ranking[x["severity"]] > ranking[unique[x["fingerprint"]]["severity"]]:
            unique[x["fingerprint"]] = x
    findings = sorted(unique.values(), key=lambda x: (-ranking[x["severity"]], x["fingerprint"]))
    counts = {s: sum(x["severity"] == s for x in findings) for s in ranking}
    native_blocked = bool(scan["coverage_gaps"] or any(
        x["severity"] in ("critical", "high") for x in scan["findings"]))
    if scan["coverage_gaps"]:
        blockers.append("Native scan has coverage gaps")
    if counts["critical"] or counts["high"]:
        blockers.append("Critical or high findings require remediation")
    return {k: v for k, v in scan.items() if k not in ("paths", "findings")} | {
        "version": VERSION, "findings": findings, "counts": counts,
        "native_gate": "blocked" if native_blocked else "pass",
        "security_gate": "blocked" if blockers else "pass",
        "required_tools": sorted(required), "evidence": evidence_rows, "blockers": blockers,
        "scope": "committed Git objects only; ignored/uncommitted data and history excluded",
        "limitations": "Heuristic native scan; signed reports attest reviewer claims, not scanner execution or complete safety. No release authorization."}

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=("scan", "gate"))
    p.add_argument("--repo", required=True, type=Path)
    p.add_argument("--commit", default="HEAD")
    p.add_argument("--require", action="append", choices=sorted(TOOLS), default=[])
    p.add_argument("--evidence", action="append", default=[], metavar="TOOL=DIRECTORY")
    p.add_argument("--trusted-key", type=Path)
    p.add_argument("--trusted-key-sha256")
    p.add_argument("--openssl", default="openssl", help="operator-selected trusted OpenSSL executable")
    a = p.parse_args(argv)
    try:
        supplied = {}
        for item in a.evidence:
            tool, sep, path = item.partition("=")
            need(sep and path and tool in TOOLS and tool not in supplied, "Invalid or duplicate evidence argument")
            supplied[tool] = Path(path)
        result = evaluate(inspect(a.repo.resolve(strict=True), a.commit), supplied,
                          a.require, a.trusted_key, a.trusted_key_sha256, a.openssl)
        need(commit_id(a.repo.resolve(strict=True), a.commit) == result["commit"],
             "Selected commit changed while evaluating evidence")
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["native_gate" if a.command == "scan" else "security_gate"] == "pass" else 2
    except (Blocked, OSError, ValueError, TypeError, KeyError, OverflowError,
            RecursionError, subprocess.SubprocessError):
        # Never include exception payloads; scanner input may contain credentials.
        print(json.dumps({"version": VERSION, "native_gate": "blocked", "security_gate": "blocked",
                          "blockers": ["Invalid input, unavailable Git, unsafe or over-budget source"]}))
        return 2

if __name__ == "__main__":
    sys.exit(main())
