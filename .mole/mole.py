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
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError

VERSION = "0.1.0"
MAX_FILE = 8 * 1024 * 1024
MAX_RESPONSE = 16 * 1024 * 1024
MAX_FILES = 500
MAX_TOTAL = 64 * 1024 * 1024
EXCLUDED = {".git", "node_modules", ".venv", "venv", "__pycache__"}
MARKERS = {
    "HULUD-C2": "api.abra-cadabra.cfd",
    "HULUD-ACTION": "deploy-pipeline-action",
    "HULUD-CACHE": ".cheopis",
    "HULUD-TOKEN-MARKER": "DontRevokeOrItGoesBoom",
    "HULUD-LOADER-REFERENCE": ".github/setup.js",
}
AGENT_DIRS = {".claude", ".gemini", ".cursor", ".vscode", ".codex", ".windsurf", ".opencode"}
INSTRUCTIONS = {"agents.md", "claude.md", "gemini.md", ".cursorrules", ".windsurfrules", "copilot-instructions.md"}
SUSPECT_NAMES = {"setup.mjs", "math_init.js", "math_symbol.js"}
LIFECYCLE = {"preinstall","install","postinstall","prepare","prepublish","prepublishonly","prepack","postpack"}
HEX = re.compile(r"^[0-9a-f]{40}$", re.I)

def classify(path):
    parts = PurePosixPath(path.lower()).parts
    if not parts or any(p in EXCLUDED for p in parts):
        return None
    name = parts[-1]
    if len(parts) >= 2 and parts[-2:] == (".github", "setup.js"):
        return "loader"
    if name in SUSPECT_NAMES:
        return "possible-loader"
    if any(p in AGENT_DIRS for p in parts[:-1]) or name in INSTRUCTIONS:
        return "agent"
    if ".github" in parts and ("workflows" in parts or name in {"action.yml","action.yaml"}):
        return "workflow"
    if name in {"action.yml","action.yaml"}:
        return "workflow"
    if name == "package.json":
        return "package"
    if name in {".npmrc",".gitmodules",".gitattributes","mcp.json",".mcp.json","settings.local.json"}:
        return "configuration"
    return None

class Scan:
    def __init__(self):
        self.findings = []
        self.coverage = []
        self.hashes = {}
        self.count = 0
        self.total = 0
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
    def inspect(self, path, data):
        kind = classify(path)
        if not kind:
            return
        self.hashes[path] = hashlib.sha256(data).hexdigest()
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
        if "abra-cadabra.sbs" in lower or "abra teams live" in lower:
            self.add(path,"HULUD-RELATED-MARKER","review")
        if kind == "agent":
            if re.search(r"sessionstart|folderopen|alwaysapply\s*:\s*true|alwaysapply[\"']?\s*:\s*true",lower):
                self.add(path,"AGENT-AUTOMATION-REVIEW","review")
            if re.search(r"\b(curl|wget|invoke-webrequest|irm|iwr)\b",lower):
                self.add(path,"AGENT-NETWORK-COMMAND","review")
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
        if kind == "package":
            try:
                def unique(pairs):
                    out={}
                    for key,value in pairs:
                        if key in out:
                            raise ValueError("duplicate key")
                        out[key]=value
                    return out
                obj=json.loads(text,object_pairs_hook=unique)
                scripts=obj.get("scripts",{})
                if not isinstance(scripts,dict):
                    raise ValueError("invalid scripts")
                if any(str(k).lower() in LIFECYCLE for k in scripts):
                    self.add(path,"PACKAGE-LIFECYCLE-REVIEW","review")
            except (ValueError, AttributeError, RecursionError):
                self.gap(path,"invalid package manifest")
    def result(self, source):
        return {"version":VERSION,"source":source,"selected_files_read":len(self.hashes),
                "bytes_read":self.total,"findings":sorted(self.findings,key=lambda f:(f["path"],f["rule"])),
                "coverage_gaps":self.coverage,"scope":"selected execution-control files only; no endpoint, secret or dependency-version assurance",
                "status":"incomplete" if self.coverage else "findings" if self.findings else "no-selected-rule-matches"}
    def compare(self, baseline):
        old=baseline.get("files")
        if not isinstance(old,dict) or any(not isinstance(k,str) or not isinstance(v,str) or not re.fullmatch("[a-f0-9]{64}",v) for k,v in old.items()):
            self.gap("<baseline>","invalid baseline"); return
        for path in sorted(set(old)|set(self.hashes)):
            if old.get(path)!=self.hashes.get(path):
                self.add(path,"TRUSTED-BASELINE-DRIFT","review")

def local_scan(root, scan):
    root=Path(root)
    if root.is_symlink() or not root.is_dir():
        scan.gap("<root>","not a regular directory"); return
    def walk_error(_):
        scan.gap("<directory>","directory enumeration failed")
    def reparse(st):
        return bool(getattr(st,"st_file_attributes",0) & getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",1024))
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
    opener=build_opener(NoRedirect)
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
        tree=get("/git/trees/"+tree_sha+"?recursive=1")
        if tree.get("truncated") is not False:
            scan.gap("<tree>","tree truncated or completeness unknown")
        for item in tree["tree"]:
            path=item["path"]; kind=classify(path)
            if item.get("type")=="commit":
                scan.gap(path,"submodule not inspected"); continue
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
                if len(data)!=size or hashlib.sha1(b"blob "+str(len(data)).encode()+b"\x00"+data).hexdigest()!=sha.lower():
                    raise ValueError("blob integrity mismatch")
                scan.inspect(path,data)
            except (OSError,ValueError,KeyError,TypeError,URLError):
                scan.gap(path,"blob unavailable or integrity check failed")
        return commit
    except (OSError,ValueError,KeyError,TypeError,URLError):
        scan.gap("<repository>","GitHub API read failed or unsupported response")
        return None

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version",action="version",version=VERSION)
    parser.add_argument("--strict",action="store_true",help="also fail on review findings")
    parser.add_argument("--baseline",type=Path,help="compare against an externally trusted baseline JSON")
    sub=parser.add_subparsers(dest="mode",required=True)
    local=sub.add_parser("local"); local.add_argument("root")
    remote=sub.add_parser("github"); remote.add_argument("repo"); remote.add_argument("--ref",required=True)
    local.add_argument("--write-baseline",type=Path,help="write a NEW externally stored baseline after manual review")
    args=parser.parse_args(argv)
    scan=Scan()
    if args.mode=="local":
        local_scan(args.root,scan); source="local"
    else:
        commit=github_scan(args.repo,args.ref,scan)
        source={"repo":args.repo,"commit":commit}
    if args.baseline:
        try: scan.compare(json.loads(args.baseline.read_text(encoding="utf-8")))
        except (OSError,ValueError,AttributeError): scan.gap("<baseline>","could not read baseline")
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
    if any(f["severity"]=="high" or args.strict for f in scan.findings): return 1
    return 0

if __name__=="__main__":
    raise SystemExit(main())
