#!/usr/bin/env python3
"""Validate and compare paired engineering evaluation observations; no invented results."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import sys


def require(ok, msg):
    if not ok: raise ValueError(msg)


def read(path):
    p=Path(path); require(p.stat().st_size <= 8*1024*1024,'Input too large'); return json.loads(p.read_text(encoding='utf-8'))


def valid_number(x): return type(x) in (int,float) and math.isfinite(x) and x>=0


def compare(manifest, baseline, candidate):
    require(set(manifest)=={'schema','configuration','tasks'} and manifest['schema']==1,'Invalid manifest')
    require(isinstance(manifest['configuration'],dict) and all(k in manifest['configuration'] for k in ('model','revision','token_budget','time_budget_seconds','grader_revision','environment')),'Specify equal model, revision, budgets, grader and environment')
    fingerprint=hashlib.sha256(json.dumps(manifest,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    tasks=manifest['tasks']; require(isinstance(tasks,list) and tasks and all(isinstance(t,str) and t for t in tasks) and len(set(tasks))==len(tasks),'Invalid task IDs')
    def validate(run):
        require(set(run)=={'manifest_sha256','system','observations'} and run['manifest_sha256']==fingerprint,'Manifest mismatch')
        require(isinstance(run['system'],str) and run['system'],'Missing system label')
        obs=run['observations']; require(isinstance(obs,dict) and set(obs)==set(tasks),'Missing or extra task observations')
        for x in obs.values():
            require(set(x)=={'passed','seconds','tokens','regressions'} and type(x['passed']) is bool and valid_number(x['seconds']) and all(type(x[k]) is int and x[k]>=0 for k in ('tokens','regressions')),'Invalid observation')
        return obs
    a,b=validate(baseline),validate(candidate); require(baseline['system']!=candidate['system'],'Distinct systems required')
    def summary(obs):
        return {'passed':sum(v['passed'] for v in obs.values()),'success_percent':100*sum(v['passed'] for v in obs.values())/len(tasks),'seconds':sum(v['seconds'] for v in obs.values()),'tokens':sum(v['tokens'] for v in obs.values()),'regressions':sum(v['regressions'] for v in obs.values())}
    x,y=summary(a),summary(b)
    return {'manifest_sha256':fingerprint,'paired_tasks':len(tasks),'baseline':{'system':baseline['system'],**x},'candidate':{'system':candidate['system'],**y},'success_percentage_point_change':round(y['success_percent']-x['success_percent'],3),'baseline_only_passed':sum(a[k]['passed'] and not b[k]['passed'] for k in tasks),'candidate_only_passed':sum(b[k]['passed'] and not a[k]['passed'] for k in tasks),'relative_reductions_percent':{k:round(100*(x[k]-y[k])/x[k],3) if x[k] else None for k in ('seconds','tokens','regressions')},'limitations':'Compares externally supplied observations; does not authenticate graders, execute AI tasks or establish statistical significance.'}


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('manifest'); p.add_argument('baseline'); p.add_argument('candidate'); a=p.parse_args(); print(json.dumps(compare(read(a.manifest),read(a.baseline),read(a.candidate)),indent=2))

if __name__=='__main__':
    try: main()
    except (OSError,ValueError,TypeError,KeyError,AttributeError,OverflowError) as e: print('BENCHMARK BLOCKED: '+str(e),file=sys.stderr); sys.exit(2)
