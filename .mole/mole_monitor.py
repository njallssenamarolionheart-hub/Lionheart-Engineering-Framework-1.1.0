#!/usr/bin/env python3
"""Read-only GitHub inventory monitoring and defensive incident triage.

Run only from a separately trusted M.O.L.E. installation, not from a checkout
being inspected. No repository code is imported or run.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
from urllib.request import Request, build_opener, ProxyHandler

import mole

SCHEMA = "mole.inventory.v1"
MAX_PAGES = 5
PAGE_SIZE = 100
MAX_BRANCHES = PAGE_SIZE * MAX_PAGES
MAX_SCAN_BRANCHES = 4
MAX_SNAPSHOT = 256 * 1024
MAX_API_RESPONSE = 2 * 1024 * 1024
REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$")
BRANCH_RE = re.compile(r"^[^\x00-\x20\x7f]{1,1024}$")
STAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

def now():
    return datetime.now(timezone.utc).strftime(STAMP_FORMAT)

def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def branch_name(value):
    return isinstance(value,str) and BRANCH_RE.fullmatch(value) is not None

def repo_name(value):
    return isinstance(value,str) and REPO_RE.fullmatch(value) is not None

def sha(value):
    # Inventory can track either 40- or 64-hex opaque identities. The actual
    # 0.3 content scanner still supports only verified Git SHA-1 objects.
    return isinstance(value,str) and re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}",value) is not None

def validate_inventory(data):
    """Schema and identity validation. A valid digest is not authorization."""
    if not isinstance(data,dict) or set(data)!={"repository","repository_id","default_branch","branches","observed_at"}:
        raise ValueError("invalid inventory schema")
    if not repo_name(data["repository"]) or type(data["repository_id"]) is not int or data["repository_id"]<=0:
        raise ValueError("invalid repository identity")
    if not branch_name(data["default_branch"]):
        raise ValueError("invalid default branch")
    datetime.strptime(data["observed_at"],STAMP_FORMAT)
    branches=data["branches"]
    if not isinstance(branches,list) or len(branches)>MAX_BRANCHES:
        raise ValueError("invalid branch list")
    seen=set()
    for b in branches:
        if not isinstance(b,dict) or set(b)!={"name","sha","protected"} or not branch_name(b["name"]) or not sha(b["sha"]) or type(b["protected"]) is not bool:
            raise ValueError("invalid branch record")
        if b["name"] in seen: raise ValueError("duplicate branch")
        seen.add(b["name"])
    if branches and data["default_branch"] not in seen:
        raise ValueError("default branch missing from nonempty inventory")
    return data

def envelope(data):
    validate_inventory(data)
    payload={"schema":SCHEMA,"inventory":data}
    return {**payload,"sha256":hashlib.sha256(canonical(payload)).hexdigest()}

def verify_envelope(document, repo):
    if not isinstance(document,dict) or set(document)!={"schema","inventory","sha256"} or document["schema"]!=SCHEMA:
        raise ValueError("unsupported snapshot schema")
    payload={"schema":document["schema"],"inventory":document["inventory"]}
    supplied=document["sha256"]
    if not isinstance(supplied,str) or not re.fullmatch("[a-f0-9]{64}",supplied):
        raise ValueError("invalid snapshot digest")
    if not hmac.compare_digest(supplied,hashlib.sha256(canonical(payload)).hexdigest()):
        raise ValueError("snapshot digest mismatch")
    data=validate_inventory(document["inventory"])
    if data["repository"].casefold()!=repo.casefold():
        raise ValueError("snapshot repository mismatch")
    return data

def read_snapshot(path, repo):
    st=path.lstat()
    if not stat.S_ISREG(st.st_mode) or getattr(st,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",1024):
        raise ValueError("baseline must be a regular file")
    flags=os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)|getattr(os,"O_BINARY",0)
    with os.fdopen(os.open(path,flags),"rb") as f:
        opened=os.fstat(f.fileno())
        if not stat.S_ISREG(opened.st_mode) or (st.st_dev,st.st_ino)!=(opened.st_dev,opened.st_ino):
            raise ValueError("baseline changed")
        raw=f.read(MAX_SNAPSHOT+1)
    if len(raw)>MAX_SNAPSHOT: raise ValueError("snapshot exceeds limit")
    return verify_envelope(mole.strict_json(raw.decode("utf-8")),repo)

def write_snapshot(path, data):
    raw=canonical(envelope(data))+b"\n"
    if len(raw)>MAX_SNAPSHOT: raise ValueError("snapshot exceeds limit")
    # Observation only: never overwrites an independently approved baseline.
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_BINARY",0),0o600),"wb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())

class GitHubReadOnly:
    def __init__(self, repo):
        if not repo_name(repo): raise ValueError("invalid owner/name")
        self.repo=repo
        self.opener=build_opener(ProxyHandler({}),mole.NoRedirect)
    def get(self, suffix):
        # Endpoints are generated internally, never supplied by repository data.
        if suffix!="" and not re.fullmatch(r"/branches\?per_page=100&page=[1-5]",suffix):
            raise ValueError("unsupported inventory endpoint")
        headers={"Accept":"application/vnd.github+json","User-Agent":"MOLE-repository-monitor",
                 "X-GitHub-Api-Version":"2022-11-28"}
        token=os.environ.get("MOLE_GITHUB_TOKEN")
        if token: headers["Authorization"]="Bearer "+token
        req=Request("https://api.github.com/repos/"+self.repo+suffix,headers=headers,method="GET")
        with self.opener.open(req,timeout=20) as response:
            raw=response.read(MAX_API_RESPONSE+1)
            has_next=bool(re.search(r'rel="next"',response.headers.get("Link","")))
        if len(raw)>MAX_API_RESPONSE: raise ValueError("API response exceeded limit")
        return mole.strict_json(raw.decode("utf-8")),has_next

def collect_inventory(repo, client):
    meta,_=client.get("")
    if not isinstance(meta,dict) or not repo_name(meta.get("full_name")) or meta["full_name"].casefold()!=repo.casefold():
        raise ValueError("repository identity changed or response invalid")
    branches=[]
    for page in range(1,MAX_PAGES+1):
        response,has_next=client.get("/branches?per_page=100&page="+str(page))
        if not isinstance(response,list) or len(response)>PAGE_SIZE:
            raise ValueError("invalid branch page")
        for record in response:
            branches.append({"name":record["name"],"sha":record["commit"]["sha"],"protected":record["protected"]})
        if not has_next:
            # GitHub documents no next Link when no further page is available.
            break
        if page==MAX_PAGES or not response: raise ValueError("branch inventory pagination incomplete")
    branches.sort(key=lambda b:b["name"])
    return validate_inventory({"repository":meta["full_name"],"repository_id":meta["id"],
        "default_branch":meta["default_branch"],"branches":branches,"observed_at":now()})

def stable_key(data):
    return {k:v for k,v in data.items() if k!="observed_at"}

def compare_inventory(previous,current):
    if previous["repository_id"]!=current["repository_id"] or previous["repository"].casefold()!=current["repository"].casefold():
        raise ValueError("repository identity differs from baseline")
    old={b["name"]:b for b in previous["branches"]}
    new={b["name"]:b for b in current["branches"]}
    changes=[]
    if previous["default_branch"]!=current["default_branch"]:
        changes.append({"type":"default_branch_changed","before":previous["default_branch"],"after":current["default_branch"]})
    for name in sorted(set(old)|set(new)):
        if name not in old:
            changes.append({"type":"branch_added","branch":name,"after":new[name]["sha"]})
        elif name not in new:
            changes.append({"type":"branch_removed","branch":name,"before":old[name]["sha"]})
        else:
            if old[name]["sha"]!=new[name]["sha"]:
                changes.append({"type":"head_changed","branch":name,"before":old[name]["sha"],"after":new[name]["sha"]})
            if old[name]["protected"]!=new[name]["protected"]:
                changes.append({"type":"protection_changed","branch":name,
                                "before":old[name]["protected"],"after":new[name]["protected"]})
    return changes

def select_branches(data, mode, changes):
    inventory={b["name"]:b for b in data["branches"]}
    if mode=="none": selected=set()
    elif mode=="default": selected={data["default_branch"]} & inventory.keys()
    elif mode=="all": selected=set(inventory)
    elif mode=="changed":
        selected={c["branch"] for c in changes if c["type"] in {"branch_added","head_changed","protection_changed"}}
        selected.update(c["after"] for c in changes if c["type"]=="default_branch_changed")
        selected &= inventory.keys()
    else: raise ValueError("unsupported inspection mode")
    ordered=sorted(selected,key=lambda n:(n!=data["default_branch"],n))
    return [inventory[n] for n in ordered[:MAX_SCAN_BRANCHES]],ordered[MAX_SCAN_BRANCHES:]

def triage(gaps, blocking, changes, unprotected, reviews, inspected):
    # No automated writes, deletions, quarantine, token revocation or notification.
    if blocking:
        return {"priority":"urgent","action":"hold_and_investigate",
                "recommendations":["Pause execution of suspected repository and affected CI jobs using a clean administrator environment.",
                "Where feasible isolate potentially affected endpoints from the network and preserve evidence. Do not open suspect workspaces.",
                "Engage incident responders; coordinate credential rotation from a clean system after endpoint containment. A reported variant may be destructive when a token is revoked.",
                "Independently verify and restore trusted source before resuming automation."]}
    if gaps:
        return {"priority":"incomplete","action":"hold_security_decision",
                "recommendations":["Resolve unavailable, unstable, or over-limit observations before relying on the scan.",
                "Use a reviewed immutable commit and independently trusted snapshot; do not declare the repository clean."]}
    if changes or unprotected or reviews:
        return {"priority":"review","action":"review_before_trust",
                "recommendations":["Review changed branch heads and execution-control files against authorized changes.",
                "Verify branch protections, ruleset enforcement and GitHub account activity independently. Branch movement alone does not establish compromise."]}
    return {"priority":"informational","action":"continue_monitoring",
            "recommendations":["No blocking indicators were found in the scope actually inspected. This is a limited observation, not proof of safety." if inspected else
                               "Inventory only; no repository content was inspected. Perform a static scan before trusting source."]}

def monitor(repo, baseline=None, mode="none", client=None, scanner=mole.github_scan):
    report={"version":mole.VERSION,"repository":repo,"inventory":None,"inventory_stable":False,
            "baseline_compared":False,"baseline_observed_at":None,"changes":[],"unprotected_branches":[],
            "inspected_branches":[],"uninspected_branches":[],"coverage_gaps":[],"blocking_findings":0,
            "review_findings":0,"scope":"observed branch metadata and explicitly selected immutable commits; no account logs or endpoint assurance"}
    gaps=report["coverage_gaps"]
    try:
        client=client or GitHubReadOnly(repo)
        current=collect_inventory(repo,client)
    except (OSError,ValueError,KeyError,TypeError,AttributeError,RecursionError):
        gaps.append("inventory unavailable, invalid, or incomplete")
        report["triage"]=triage(gaps,0,[],[],0,False)
        return report
    report["inventory"]=current
    report["unprotected_branches"]=[b["name"] for b in current["branches"] if not b["protected"]]
    if baseline is not None:
        try:
            validate_inventory(baseline)
            report["changes"]=compare_inventory(baseline,current)
            report["baseline_compared"]=True
            report["baseline_observed_at"]=baseline["observed_at"]
        except (ValueError,TypeError,KeyError):
            gaps.append("approved baseline is invalid or belongs to a different repository identity")
    if mode=="changed" and not report["baseline_compared"]:
        gaps.append("changed-branch inspection requires a verified comparable approved baseline")
        selected,omitted=[],[]
    else:
        selected,omitted=select_branches(current,mode,report["changes"])
    if omitted: gaps.append("requested branch inspection exceeded scan limit")
    for b in selected:
        s=mole.Scan()
        if not mole.HEX.fullmatch(b["sha"]):
            s.gap("<branch>","content scanner supports only 40-hex Git commit identities")
            resolved=None
        else:
            try:
                resolved=scanner(repo,b["sha"],s)
            except (OSError,ValueError,KeyError,TypeError,AttributeError,RecursionError):
                resolved=None
        if not isinstance(resolved,str) or resolved.lower()!=b["sha"].lower():
            s.gap("<branch>","immutable head could not be verified")
        summary=s.result({"commit":b["sha"]})
        report["inspected_branches"].append({"branch":b["name"],"commit":b["sha"],"result":summary})
        if s.coverage: gaps.append("one or more selected branches have scan coverage gaps")
        report["blocking_findings"]+=sum(f["severity"]=="high" for f in s.findings)
        report["review_findings"]+=sum(f["severity"]=="review" for f in s.findings)
    attempted={b["name"] for b in selected}
    report["uninspected_branches"]=[b["name"] for b in current["branches"] if b["name"] not in attempted]
    try:
        after=collect_inventory(repo,client)
        if stable_key(current)!=stable_key(after):
            gaps.append("inventory changed during observation; repeat on stable heads")
        else:
            report["inventory_stable"]=True
    except (OSError,ValueError,KeyError,TypeError,AttributeError,RecursionError):
        gaps.append("second inventory observation unavailable")
    report["triage"]=triage(gaps,report["blocking_findings"],report["changes"],
                            report["unprotected_branches"],report["review_findings"],bool(selected))
    return report

def exit_code(report,block_changes=False,require_protection=False):
    if report["coverage_gaps"]: return 2
    if report["blocking_findings"]: return 1
    if block_changes and report["changes"]: return 1
    if require_protection and report["unprotected_branches"]: return 1
    return 0

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version",action="version",version=mole.VERSION)
    p.add_argument("repository",help="GitHub OWNER/REPO")
    p.add_argument("--approved-baseline",type=Path,help="independently reviewed external inventory snapshot")
    p.add_argument("--save-observation",type=Path,help="new external snapshot file; never overwrites")
    p.add_argument("--inspect",choices=["none","default","changed","all"],default="none")
    p.add_argument("--block-changes",action="store_true",help="policy failure on inventory drift")
    p.add_argument("--require-protected-branches",action="store_true")
    args=p.parse_args(argv)
    if not repo_name(args.repository): p.error("repository must be OWNER/REPO")
    if (args.inspect=="changed" or args.block_changes) and not args.approved_baseline:
        p.error("comparison requires --approved-baseline")
    baseline=None
    if args.approved_baseline:
        try:
            baseline=read_snapshot(args.approved_baseline,args.repository)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):
            print(json.dumps({"version":mole.VERSION,"coverage_gaps":["approved baseline unavailable or invalid"],
                              "triage":{"priority":"incomplete","action":"hold_security_decision"}},indent=2))
            return 2
    report=monitor(args.repository,baseline,args.inspect)
    if args.save_observation:
        if report["inventory_stable"] and report["inventory"] is not None and (baseline is None or report["baseline_compared"]):
            try:
                write_snapshot(args.save_observation,report["inventory"])
                report["observation_saved"]=True
            except (OSError,ValueError,TypeError):
                report["coverage_gaps"].append("observation could not be saved; destination must be new")
                report["observation_saved"]=False
        else:
            report["coverage_gaps"].append("observation not saved because inventory is unstable or invalid")
            report["observation_saved"]=False
        report["triage"]=triage(report["coverage_gaps"],report["blocking_findings"],report["changes"],
                                report["unprotected_branches"],report["review_findings"],bool(report["inspected_branches"]))
    print(json.dumps(report,indent=2,ensure_ascii=True))
    return exit_code(report,args.block_changes,args.require_protected_branches)

if __name__=="__main__":
    raise SystemExit(main())
