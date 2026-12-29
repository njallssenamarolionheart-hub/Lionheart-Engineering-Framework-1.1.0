#!/usr/bin/env python3
"""M.O.L.E. static repository preflight. No target code is executed."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from urllib.parse import quote
from urllib.request import Request, build_opener, HTTPRedirectHandler, ProxyHandler
from urllib.error import HTTPError, URLError

VERSION = "0.3.0"
RULESET = "2026-12-24"
MAX_FILE = 8 * 1024 * 1024
MAX_RESPONSE = 16 * 1024 * 1024
MAX_FILES = 500
MAX_TOTAL = 64 * 1024 * 1024
MAX_TREE_ENTRIES = 100_000
MAX_BASELINE = 2 * 1024 * 1024
EXCLUDED = {".git", "node_modules", ".venv", "venv", "__pycache__"}
MARKERS = {
    "HULUD-C2": "api.abra-cadabra.cfd",
    "HULUD-ACTION": "deploy-pipeline-action",
    "HULUD-CACHE": ".cheopis",
    "HULUD-TOKEN-MARKER": "DontRevokeOrItGoesBoom",
    "HULUD-LOADER-REFERENCE": ".github/setup.js",
}
# Git blob SHA-1 (not plain file SHA-1). AIR Research, 2026-12-10.
# Exact known malicious artifacts; never retrieve a suspected binary for testing.
KNOWN_BLOBS = {
    "effc42b1de6c9510eb09208a6209f3ba0ac1b2c7",
    "e2a819ffbe0f9914e9f767120ce99a0da73acd46",
    "9a082a2fbb9cdab147186cffc34409e9237ebf6f",
    "8fc48896f14579a25829e7c63e19c12b1f966814",
    "bd35a71894d14ed9b9367c39a7f6175fd32ee252",
}
AGENT_DIRS = {".claude", ".gemini", ".cursor", ".vscode", ".codex", ".windsurf", ".opencode",
              ".agents", ".agent", ".continue", ".devcontainer", ".roo", ".kilocode", ".aider"}
CONTROL_NAMES = {"pyproject.toml","setup.py","setup.cfg","makefile","dockerfile",
                 ".pre-commit-config.yaml",".pre-commit-config.yml",
                 ".gitattributes",".gitmodules",".npmrc","package-lock.json","npm-shrinkwrap.json",
                 "pnpm-lock.yaml","yarn.lock","bun.lock","uv.lock","poetry.lock",
                 "requirements.txt","pipfile","pipfile.lock"}

INSTRUCTIONS = {"agents.md", "claude.md", "gemini.md", ".cursorrules", ".windsurfrules", "copilot-instructions.md", "skill.md", "opencode.json", "opencode.jsonc", ".aider.conf.yml"}
SUSPECT_NAMES = {"setup.mjs", "math_init.js", "math_symbol.js"}
LIFECYCLE = {"preinstall","install","postinstall","prepare","prepublish","prepublishonly","prepack","postpack"}
HEX = re.compile(r"^[0-9a-f]{40}$", re.I)

def valid_git_path(path):
    return (isinstance(path,str) and bool(path) and not path.startswith("/")
            and "\x00" not in path and "\\" not in path
            and all(part not in {"", ".", ".."} for part in path.split("/")))

def git_blob_sha(data):
    return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\x00"+data).hexdigest()

def classify(path):
    parts = PurePosixPath(path.lower()).parts
    if not parts or any(p in EXCLUDED for p in parts):
        return None
    name = parts[-1]
    if ".mole" in parts[:-1]:
        # Only integrity fingerprinting: never match M.O.L.E.'s own rule literals.
        return "guard"
    if len(parts) >= 2 and parts[-2:] == (".github", "setup.js"):
        return "loader"
    if name in SUSPECT_NAMES or parts[-2:] == ("prep","index.js"):
        return "possible-loader"
    if any(p in AGENT_DIRS for p in parts[:-1]) or name in INSTRUCTIONS or (
        ".github" in parts and any(x in parts for x in ("instructions","prompts","agents","skills"))):
        return "agent"
    if (".github" in parts and "workflows" in parts) or name in {"action.yml","action.yaml"}:
        return "workflow"
    if ".github" in parts and "actions" in parts:
        return "automation"
    if name == "package.json":
        return "package"
    if name in {"mcp.json",".mcp.json","settings.local.json"}:
        return "agent"
    if name in CONTROL_NAMES:
        return "control"
    return None

def strict_json(text):
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key]=value
        return result
    def no_constant(_):
        raise ValueError("non-JSON constant")
    return json.loads(text,object_pairs_hook=unique,parse_constant=no_constant)

def json_pairs(obj):
    # Iterative traversal: no unbounded Python recursion of nested decoded objects.
    nodes=[obj]
    while nodes:
        value=nodes.pop()
        if isinstance(value,dict):
            for key,child in value.items():
                yield key.lower(),child
                nodes.append(child)
        elif isinstance(value,list):
            nodes.extend(value)


class Scan:
    def __init__(self):
        self.findings = []
        self.coverage = []
        self.hashes = {}
        self.count = 0
        self.total = 0
        self.drift = []
        self.tree_entries = 0
        self.exact_blob_matches = set()
    def add(self, path, rule, severity):
        entry = {"path":path, "rule":rule, "severity":severity}
        if entry not in self.findings:
            self.findings.append(entry)
    def gap(self, path, reason):
        self.coverage.append({"path":path,"reason":reason})
    def permit(self, path, size):
        if size < 0 or size > MAX_FILE or self.count >= MAX_FILES or self.total + size > MAX_TOTAL:
            self.gap(path,"scan limit exceeded")
            return False
        self.count += 1
        self.total += size
        return True
    def fingerprint(self, path, sha):
        if sha.lower() in KNOWN_BLOBS:
            self.exact_blob_matches.add(path)
            self.add(path,"HULUD-KNOWN-GIT-BLOB","high")

    def inspect(self, path, data):
        kind = classify(path)
        if not kind:
            return
        self.hashes[path] = hashlib.sha256(data).hexdigest()
        self.fingerprint(path,git_blob_sha(data))
        if kind == "guard":
            return
        if kind == "loader":
            self.add(path,"HULUD-LOADER-PATH","high")
        elif kind == "possible-loader":
            self.add(path,"HULUD-RELATED-FILENAME","review")
        try:
            text = data.decode("utf-8-sig")
        except UnicodeError:
            self.gap(path,"selected file is not UTF-8")
            return
        lower = text.lower().replace("\\","/")
        for rule, marker in MARKERS.items():
            if marker.lower() in lower:
                self.add(path,rule,"high")
        if any(marker in lower for marker in ("abra-cadabra.sbs","abra teams live","deploy-hook-action","deploy-utils-action")):
            self.add(path,"HULUD-RELATED-MARKER","review")
        if kind == "agent":
            if re.search(r"sessionstart|folderopen|alwaysapply\s*:\s*true|alwaysapply[\"']?\s*:\s*true",lower):
                self.add(path,"AGENT-AUTOMATION-REVIEW","review")
            if re.search(r"\b(curl|wget|invoke-webrequest|irm|iwr)\b",lower):
                self.add(path,"AGENT-NETWORK-COMMAND","review")
            # Parse strict JSON where the format is actually JSON. VS Code permits
            # JSONC, so failed parsing is a review lead, not proof of malware.
            if path.lower().endswith((".json",".jsonc")):
                try:
                    obj=strict_json(text)
                    for key,value in json_pairs(obj):
                        if key in {"hooks","mcpservers","mcp_servers","servers"} and value:
                            self.add(path,"AGENT-EXECUTION-CONFIG-REVIEW","review")
                        if key in {"command","script","executable"} and isinstance(value,str):
                            self.add(path,"AGENT-EXECUTABLE-REFERENCE","review")
                        if key == "runon" and isinstance(value,str) and value.lower()=="folderopen":
                            self.add(path,"AGENT-AUTOMATION-REVIEW","review")
                except (ValueError,RecursionError,TypeError):
                    self.add(path,"AGENT-STRUCTURED-PARSE-REVIEW","review")
        if kind == "workflow":
            for match in re.finditer(r"(?mi)^\s*(?:-\s*)?uses\s*:\s*['\"]?([^\s#'\"]+)",text):
                target=match.group(1)
                if target.startswith("./"):
                    self.add(path,"LOCAL-ACTION-REVIEW","review")
                elif "@" not in target or not HEX.fullmatch(target.rsplit("@",1)[-1]):
                    self.add(path,"WORKFLOW-ACTION-NOT-SHA-PINNED","review")
            if re.search(r"(?m)^\s*pull_request_target\s*:",lower) or re.search(r"\bon\s*:\s*\[?[^\n]*pull_request_target",lower):
                self.add(path,"WORKFLOW-PR-TARGET-REVIEW","review")
            if re.search(r"(?m)^\s*permissions\s*:\s*write-all\b",lower):
                self.add(path,"WORKFLOW-WRITE-ALL","review")
            if re.search(r"(?m)^\s*(?:contents|actions|id-token|packages|pull-requests)\s*:\s*write\b",lower):
                self.add(path,"WORKFLOW-PRIVILEGED-PERMISSION","review")
            if re.search(r"\$\{\{\s*secrets\.",lower):
                self.add(path,"WORKFLOW-SECRET-USE-REVIEW","review")
            if re.search(r"(?m)^\s*runs-on\s*:.*self-hosted",lower):
                self.add(path,"WORKFLOW-SELF-HOSTED-RUNNER-REVIEW","review")
            if "pull_request_target" in lower and re.search(r"(?m)^\s*ref\s*:.*pull_request\.head",lower):
                self.add(path,"WORKFLOW-UNTRUSTED-PR-CHECKOUT-REVIEW","review")
        if kind == "package":
            try:
                obj=strict_json(text)
                scripts=obj.get("scripts",{})
                if not isinstance(scripts,dict):
                    raise ValueError("invalid scripts")
                if any(str(k).lower() in LIFECYCLE for k in scripts):
                    self.add(path,"PACKAGE-LIFECYCLE-REVIEW","review")
            except (ValueError, AttributeError, RecursionError):
                self.gap(path,"invalid package manifest")
    def result(self, source):
        return {"version":VERSION,"source":source,"selected_files_read":len(self.hashes),
                "ruleset":RULESET,"bytes_read":self.total,"tree_entries_examined":self.tree_entries,
                "known_blob_matches":len(self.exact_blob_matches),"control_file_drift":self.drift,"findings":sorted(self.findings,key=lambda f:(f["path"],f["rule"])),
                "coverage_gaps":self.coverage,"scope":"selected content and (GitHub mode) all returned blob identifiers; no endpoint, secret or dependency-version assurance",
                "status":"incomplete" if self.coverage else "findings" if self.findings else "no-selected-rule-matches"}
    def compare(self, baseline):
        if not isinstance(baseline,dict):
            self.gap("<baseline>","baseline must be an object"); return
        old=baseline.get("files")
        if not isinstance(old,dict) or any(not isinstance(k,str) or not isinstance(v,str) or not re.fullmatch("[a-f0-9]{64}",v) for k,v in old.items()):
            self.gap("<baseline>","invalid baseline"); return
        for path in sorted(set(old)|set(self.hashes)):
            if old.get(path)!=self.hashes.get(path):
                change="added" if path not in old else "removed" if path not in self.hashes else "modified"
                self.drift.append({"path":path,"change":change})
                self.add(path,"TRUSTED-BASELINE-DRIFT","review")

def local_scan(root, scan):
    root=Path(root)
    def reparse(st):
        return bool(getattr(st,"st_file_attributes",0) & getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",1024))
    try:
        rootstat=root.lstat()
        if not stat.S_ISDIR(rootstat.st_mode) or reparse(rootstat):
            raise OSError("unsafe root")
    except OSError:
        scan.gap("<root>","not a regular directory"); return
    def walk_error(_):
        scan.gap("<directory>","directory enumeration failed")
    for directory, dirs, files in os.walk(root,followlinks=False,onerror=walk_error):
        d=Path(directory)
        for name in list(dirs):
            p=d/name
            if name.lower() in EXCLUDED:
                dirs.remove(name); continue
            try:
                st=p.lstat()
                if stat.S_ISLNK(st.st_mode) or reparse(st):
                    dirs.remove(name)
                    scan.gap(p.relative_to(root).as_posix(),"linked directory not traversed")
            except OSError:
                dirs.remove(name); scan.gap(p.relative_to(root).as_posix(),"directory metadata unavailable")
        for name in files:
            p=d/name; path=p.relative_to(root).as_posix()
            if not classify(path): continue
            try:
                st=p.lstat()
                if not stat.S_ISREG(st.st_mode) or reparse(st):
                    scan.gap(path,"not a regular file"); continue
                if not scan.permit(path,st.st_size): continue
                flags=os.O_RDONLY | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_NONBLOCK",0) | getattr(os,"O_BINARY",0)
                with os.fdopen(os.open(p,flags),"rb") as f:
                    opened=os.fstat(f.fileno())
                    if not stat.S_ISREG(opened.st_mode) or (st.st_dev,st.st_ino)!=(opened.st_dev,opened.st_ino):
                        scan.gap(path,"file changed during inspection"); continue
                    data=f.read(st.st_size+1)
                if len(data)!=st.st_size:
                    scan.gap(path,"file changed during inspection"); continue
                scan.inspect(path,data)
            except OSError:
                scan.gap(path,"file could not be read")

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def github_scan(repo, ref, scan):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*",repo):
        scan.gap("<repository>","invalid owner/name"); return None
    token=os.environ.get("MOLE_GITHUB_TOKEN")
    opener=build_opener(ProxyHandler({}),NoRedirect)
    def get(endpoint):
        headers={"Accept":"application/vnd.github+json","User-Agent":"MOLE-static-scanner",
                 "X-GitHub-Api-Version":"2022-11-28"}
        if token: headers["Authorization"]="Bearer "+token
        with opener.open(Request("https://api.github.com/repos/"+repo+endpoint,headers=headers), timeout=20) as response:
            data=response.read(MAX_RESPONSE+1)
        if len(data)>MAX_RESPONSE: raise ValueError("response size limit")
        return json.loads(data)
    try:
        snapshot=get("/commits/"+quote(ref,safe=""))
        commit=snapshot["sha"]
        tree_sha=snapshot["commit"]["tree"]["sha"]
        if not HEX.fullmatch(commit) or not HEX.fullmatch(tree_sha):
            raise ValueError("invalid commit or tree")
        if HEX.fullmatch(ref) and commit.lower()!=ref.lower():
            raise ValueError("resolved commit differs from requested immutable ref")
        tree=get("/git/trees/"+tree_sha+"?recursive=1")
        if tree.get("truncated") is not False:
            scan.gap("<tree>","tree truncated or completeness unknown")
        entries=tree["tree"]
        if not isinstance(entries,list) or len(entries)>MAX_TREE_ENTRIES:
            scan.gap("<tree>","invalid or excessive tree entries"); return None
        seen=set()
        for item in entries:
            path=item["path"]
            if not valid_git_path(path) or path in seen:
                scan.gap("<tree>","invalid or duplicate tree path"); continue
            seen.add(path)
            scan.tree_entries+=1
            kind=classify(path)
            if item.get("type")=="blob":
                sha=item.get("sha")
                if not isinstance(sha,str) or not HEX.fullmatch(sha):
                    scan.gap(path,"invalid blob identity"); continue
                scan.fingerprint(path,sha)
            if item.get("type")=="commit":
                scan.gap(path,"submodule not inspected"); continue
            if item.get("type") not in {"blob","tree","commit"}:
                scan.gap(path,"unknown Git entry type"); continue
            if not kind or item.get("type")=="tree": continue
            if item.get("type")!="blob" or item.get("mode") not in {"100644","100755"}:
                scan.gap(path,"non-regular Git entry"); continue
            size=item.get("size",-1)
            if not isinstance(size,int):
                scan.gap(path,"blob size unavailable"); continue
            if not scan.permit(path,size): continue
            try:
                sha=item["sha"]
                if not HEX.fullmatch(sha): raise ValueError("invalid blob sha")
                blob=get("/git/blobs/"+sha)
                if blob.get("encoding")!="base64": raise ValueError("unsupported blob encoding")
                data=base64.b64decode("".join(blob["content"].split()),validate=True)
                if len(data)!=size or git_blob_sha(data)!=sha.lower():
                    raise ValueError("blob integrity mismatch")
                scan.inspect(path,data)
            except (OSError,ValueError,KeyError,TypeError,URLError):
                scan.gap(path,"blob unavailable or integrity check failed")
        return commit
    except (OSError,ValueError,KeyError,TypeError,AttributeError,RecursionError,URLError):
        scan.gap("<repository>","GitHub API read failed or unsupported response")
        return None

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version",action="version",version=VERSION)
    parser.add_argument("--strict",action="store_true",help="also fail on review findings")
    parser.add_argument("--baseline",type=Path,help="compare against an externally trusted baseline JSON")
    parser.add_argument("--block-drift",action="store_true",help="fail when trusted execution-control fingerprints change")
    sub=parser.add_subparsers(dest="mode",required=True)
    local=sub.add_parser("local"); local.add_argument("root")
    remote=sub.add_parser("github"); remote.add_argument("repo"); remote.add_argument("--ref",required=True)
    remote.add_argument("--compare-ref",help="compare to an independently reviewed immutable base commit (40 hex characters)")
    local.add_argument("--write-baseline",type=Path,help="write a NEW externally stored baseline after manual review")
    args=parser.parse_args(argv)
    if args.mode=="github" and args.compare_ref and not HEX.fullmatch(args.compare_ref):
        parser.error("--compare-ref must be an immutable 40-hex commit")
    if args.block_drift and not (args.baseline or (args.mode=="github" and args.compare_ref)):
        parser.error("--block-drift requires a baseline or --compare-ref")
    if args.baseline and args.mode=="github" and args.compare_ref:
        parser.error("choose either --baseline or --compare-ref")
    scan=Scan()
    if args.mode=="local":
        local_scan(args.root,scan); source="local"
    else:
        commit=github_scan(args.repo,args.ref,scan)
        source={"repo":args.repo,"commit":commit}
        if args.compare_ref:
            source["comparison_base"]=args.compare_ref.lower()
            if commit and commit.lower()==args.compare_ref.lower():
                source["comparison_base_verified"]=not scan.coverage and not any(f["severity"]=="high" for f in scan.findings)
            else:
                base=Scan()
                base_commit=github_scan(args.repo,args.compare_ref,base)
                if not base_commit or base_commit.lower()!=args.compare_ref.lower() or base.coverage or any(f["severity"]=="high" for f in base.findings):
                    scan.gap("<comparison>","base not verified, incomplete, or contains blocking findings")
                    source["comparison_base_verified"]=False
                else:
                    source["comparison_base_verified"]=True
                    scan.compare({"files":base.hashes})
    if args.baseline:
        try:
            if args.mode=="local" and args.baseline.resolve().is_relative_to(Path(args.root).resolve()):
                raise ValueError("baseline must be external")
            baseline_stat=args.baseline.lstat()
            if not stat.S_ISREG(baseline_stat.st_mode):
                raise ValueError("baseline must be a regular file")
            flags=os.O_RDONLY | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_NONBLOCK",0) | getattr(os,"O_BINARY",0)
            with os.fdopen(os.open(args.baseline,flags),"rb") as f:
                opened=os.fstat(f.fileno())
                if not stat.S_ISREG(opened.st_mode) or (baseline_stat.st_dev,baseline_stat.st_ino)!=(opened.st_dev,opened.st_ino):
                    raise ValueError("baseline changed")
                raw=f.read(MAX_BASELINE+1)
            if len(raw)>MAX_BASELINE: raise ValueError("baseline limit")
            scan.compare(strict_json(raw.decode("utf-8")))
        except (OSError,ValueError,AttributeError,RecursionError): scan.gap("<baseline>","could not read external baseline")
    if args.mode=="local" and args.write_baseline:
        if scan.coverage or any(f["severity"]=="high" for f in scan.findings):
            scan.gap("<baseline>","refused to baseline incomplete or high-risk scan")
        else:
            try:
                if args.write_baseline.resolve().is_relative_to(Path(args.root).resolve()):
                    raise OSError("baseline must reside outside target")
                with os.fdopen(os.open(args.write_baseline,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"w",encoding="utf-8") as f:
                    json.dump({"version":VERSION,"files":scan.hashes},f,indent=2,sort_keys=True)
            except OSError:
                scan.gap("<baseline>","baseline output could not be written (must be new)")
    print(json.dumps(scan.result(source),indent=2,ensure_ascii=True))
    if scan.coverage: return 2
    if args.block_drift and scan.drift: return 1
    if any(f["severity"]=="high" or args.strict for f in scan.findings): return 1
    return 0

if __name__=="__main__":
    raise SystemExit(main())
