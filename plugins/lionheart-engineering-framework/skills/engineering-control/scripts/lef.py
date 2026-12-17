#!/usr/bin/env python3
"""LEF local evidence controller. Python 3.10+, Git; no third-party dependencies."""
import argparse, hashlib, json, os, re, sqlite3, stat, subprocess, sys, tempfile, time, uuid
from pathlib import Path

VERSION = '1.1.0'
KINDS = {'test', 'build', 'security', 'lint', 'performance', 'acceptance'}
ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
class Blocked(Exception): pass

def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()
def digest(data): return hashlib.sha256(data).hexdigest()
def git(root, *args):
    r = subprocess.run(['git', '-C', str(root), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if r.returncode: raise Blocked('Git command failed: '+ ' '.join(args))
    return r.stdout

def file_hash(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        before=os.fstat(f.fileno())
        for chunk in iter(lambda:f.read(1024*1024), b''): h.update(chunk)
        after=os.fstat(f.fileno())
    if (before.st_size,before.st_mtime_ns,before.st_ino)!=(after.st_size,after.st_mtime_ns,after.st_ino):
        raise Blocked('File changed during snapshot: '+str(path))
    return h.hexdigest()

def snapshot(root):
    # Includes HEAD, index, tracked files and nonignored untracked files. No external symlink traversal.
    index=git(root,'ls-files','--stage','-z')
    if any(x.startswith(b'160000 ') for x in index.split(b'\0')): raise Blocked('Submodules require separate qualification; unsupported by this controller.')
    head=subprocess.run(['git','-C',str(root),'rev-parse','--verify','HEAD'],capture_output=True)
    paths=git(root,'ls-files','-z','--cached','--others','--exclude-standard').split(b'\0')
    entries=[]
    for raw in sorted(set(paths)-{b''}):
        rel=os.fsdecode(raw); path=root/rel
        if not path.parent.resolve().is_relative_to(root): raise Blocked('Path escapes project: '+rel)
        # Reject symlink ancestors even when they point inside the repo.
        if any(x.is_symlink() for x in path.parents if x != root and x.is_relative_to(root)):
            raise Blocked('Symlink ancestor: '+rel)
        try: st=path.lstat()
        except FileNotFoundError: entries.append([rel,'missing']); continue
        if stat.S_ISLNK(st.st_mode): entries.append([rel,'link',os.readlink(path)])
        elif stat.S_ISREG(st.st_mode): entries.append([rel,'file',bool(st.st_mode & 0o111),file_hash(path)])
        else: raise Blocked('Unsupported working tree object: '+rel)
    return digest(canon([head.stdout.decode().strip() if head.returncode==0 else 'unborn',digest(index),entries]))

def stable_snapshot(root):
    a=snapshot(root); b=snapshot(root)
    if a!=b: raise Blocked('Working tree changed during snapshot; retry when stable.')
    return a

def require_text(v, label):
    if not isinstance(v,str) or not v.strip(): raise Blocked(label+' must be nonempty text')
    return v.strip()
def plan_read(path):
    with open(path,encoding='utf-8') as f: p=json.load(f)
    if not isinstance(p,dict): raise Blocked('Plan must be a JSON object')
    if set(p)!= {'title','implementer','risk','requirements','checks'}: raise Blocked('Plan keys must be title, implementer, risk, requirements, checks')
    for k in ('title','implementer'): p[k]=require_text(p[k],k)
    if p['risk'] not in ('standard','high'): raise Blocked('risk must be standard or high')
    req=p['requirements']; checks=p['checks']
    if not isinstance(req,dict) or not req or not all(ID.fullmatch(k) and isinstance(v,str) and v.strip() for k,v in req.items()): raise Blocked('requirements must map IDs to nonempty descriptions')
    if not isinstance(checks,list) or not checks: raise Blocked('At least one check is required')
    names=set(); covered=set(); kinds=set()
    for c in checks:
        if not isinstance(c,dict) or set(c)-{'name','kind','argv','requirements','timeout'} or not {'name','kind','argv','requirements'}<=set(c): raise Blocked('Invalid check fields')
        n=c['name']; k=c['kind']; a=c['argv']; r=c['requirements']; t=c.setdefault('timeout',300)
        if not isinstance(n,str) or not ID.fullmatch(n) or n in names or k not in KINDS: raise Blocked('Invalid or duplicate check name/kind')
        if not isinstance(a,list) or not a or not all(isinstance(x,str) and x and '\0' not in x for x in a): raise Blocked('argv must be a nonempty array of nonempty strings')
        if not isinstance(r,list) or not r or not all(isinstance(x,str) and x in req for x in r): raise Blocked('Each check must map to known requirements')
        if type(t) is not int or not 1<=t<=3600: raise Blocked('timeout must be 1–3600 seconds')
        names.add(n); covered.update(r); kinds.add(k)
    if covered!=set(req): raise Blocked('Every requirement must map to a check')
    if 'test' not in kinds or (p['risk']=='high' and 'security' not in kinds): raise Blocked('Test check required; high risk also requires security check')
    return p

def load(db):
    prev='0'*64; latest=None; count=0
    for seq, timestamp, event, payload, link, hash_ in db.execute('SELECT seq, ts, event, payload, prev, hash FROM events ORDER BY seq'):
        if seq!=count+1 or link!=prev or digest(canon([seq,timestamp,event,payload,link]))!=hash_: raise Blocked('Evidence ledger integrity failure')
        latest=json.loads(payload); prev=hash_; count=seq
    return latest, count, prev

def append(db, event, state):
    _,count,prev=load(db); seq=count+1; ts=time.time_ns(); payload=canon(state).decode(); h=digest(canon([seq,ts,event,payload,prev]))
    db.execute('INSERT INTO events VALUES (?,?,?,?,?,?)',(seq,ts,event,payload,prev,h)); db.commit()

def checks_ready(state, snap):
    reasons=[]
    for c in state['plan']['checks']:
        e=state['checks'].get(c['name'])
        if not e: reasons.append(c['name']+': missing evidence')
        elif e['status']!='passed': reasons.append(c['name']+': '+e['status'])
        elif e['snapshot']!=snap: reasons.append(c['name']+': stale evidence')
    return reasons

def review_ready(state,snap):
    reasons=checks_ready(state,snap); r=state.get('review')
    if not r or r['verdict']!='pass' or r['snapshot']!=snap: reasons.append('Current passing reviewer attestation required')
    return reasons

def release_reasons(state,snap):
    reasons=review_ready(state,snap); a=state.get('approval')
    if not a or a['snapshot']!=snap: reasons.append('Current owner approval required')
    return reasons

def report(state,snap,count,head):
    reasons=release_reasons(state,snap); checks=state['plan']['checks']; result={}
    for k in state['plan']['requirements']:
        required=[c['name'] for c in checks if k in c['requirements']]
        result[k]={'checks':required,'evidence_current':all(state['checks'].get(n,{}).get('status')=='passed' and state['checks'][n]['snapshot']==snap for n in required)}
    return {'version':VERSION,'run_id':state['id'],'title':state['plan']['title'],'risk':state['plan']['risk'],'elapsed_seconds':max(0,round((time.time_ns()-state['started'])/1e9)), 'snapshot':snap,'requirements':result,'checks':state['checks'],'review':state.get('review'),'approval':state.get('approval'),'release_gate':'blocked' if reasons else 'qualified','blockers':reasons,'ledger_events':count,'ledger_head':head,'limitations':'Local attestations are not authenticated; qualification covers declared checks and Git-visible snapshot only.'}

def execute(root,c,snap,show_output=False):
    t=time.monotonic(); outcome='failed'; code=None
    # Output is not retained in the ledger; only hash and size. It can contain secrets.
    with tempfile.TemporaryFile() as log:
        try:
            proc=subprocess.run(c['argv'],cwd=root,stdout=log,stderr=subprocess.STDOUT,timeout=c['timeout'],check=False,stdin=subprocess.DEVNULL,shell=False)
            code=proc.returncode; outcome='passed' if code==0 else 'failed'
        except subprocess.TimeoutExpired: outcome='timeout'
        except OSError as e: log.write(str(e).encode()); outcome='launch-error'
        log.seek(0); h=hashlib.sha256(); size=0
        for chunk in iter(lambda:log.read(1024*1024),b''):
            h.update(chunk); size+=len(chunk)
            if show_output: sys.stderr.buffer.write(chunk)
    try: after=stable_snapshot(root)
    except (Blocked,OSError): after=None
    if after!=snap: outcome='source-changed'
    return {'status':outcome,'exit_code':code,'snapshot':snap,'after_snapshot':after,'duration_seconds':round(time.monotonic()-t,3),'output_sha256':h.hexdigest(),'output_bytes':size,'recorded_ns':time.time_ns()}

def parser():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--project',default='.',help='Git working tree'); p.add_argument('--version',action='version',version=VERSION)
    s=p.add_subparsers(dest='cmd',required=True)
    q=s.add_parser('start'); q.add_argument('--plan',required=True); q.add_argument('--replace',action='store_true',help='Explicitly supersede active run; history retained')
    q=s.add_parser('check'); q.add_argument('name'); q.add_argument('--execute',action='store_true',help='Confirm execution of the exact planned local command'); q.add_argument('--show-output',action='store_true',help='Print raw output to stderr; may contain secrets')
    q=s.add_parser('review'); q.add_argument('--reviewer',required=True); q.add_argument('--verdict',choices=['pass','fail'],required=True); q.add_argument('--note',required=True)
    q=s.add_parser('approve'); q.add_argument('--owner',required=True); q.add_argument('--note',required=True)
    for x in ('status','gate','history'): s.add_parser(x)
    q=s.add_parser('audit'); q.add_argument('--expected-head',help='Compare against a previously exported ledger head')
    return p

def main():
    a=parser().parse_args(); root=Path(os.fsdecode(git(Path(a.project),'rev-parse','--show-toplevel').rstrip(b'\n'))).resolve()
    gitdir=Path(os.fsdecode(git(root,'rev-parse','--absolute-git-dir').rstrip(b'\n'))); directory=gitdir/'lef-control'; directory.mkdir(mode=0o700,exist_ok=True)
    db=sqlite3.connect(directory/'evidence.sqlite3',timeout=10)
    try:
        db.execute('CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, ts INTEGER, event TEXT, payload TEXT, prev TEXT, hash TEXT)'); db.commit(); db.execute('BEGIN IMMEDIATE')
        state,count,head=load(db)
        if a.cmd=='audit':
            if a.expected_head and a.expected_head!=head: raise Blocked('Ledger head differs from external anchor')
            print(json.dumps({'integrity':'valid','events':count,'head':head})); return 0
        if a.cmd=='history':
            print(json.dumps([{'seq':seq,'event':event,'run_id':json.loads(payload)['id'],'hash':h} for seq,event,payload,h in db.execute('SELECT seq,event,payload,hash FROM events ORDER BY seq')],indent=2)); return 0
        if a.cmd=='start':
            if state and not a.replace: raise Blocked('Active run exists; use --replace to explicitly supersede it')
            plan=plan_read(a.plan); state={'id':uuid.uuid4().hex,'started':time.time_ns(),'plan':plan,'checks':{},'review':None,'approval':None}; append(db,'start',state); print(json.dumps({'run_id':state['id'],'plan':plan},indent=2)); return 0
        if not state: raise Blocked('No active run. Start with a reviewed plan.')
        snap=stable_snapshot(root)
        if a.cmd=='check':
            c=next((c for c in state['plan']['checks'] if c['name']==a.name),None)
            if c is None: raise Blocked('Unknown check')
            if not a.execute: raise Blocked('Inspect planned argv and explicitly supply --execute to run: '+json.dumps(c['argv']))
            e=execute(root,c,snap,a.show_output); state['checks'][a.name]=e; state['review']=None; state['approval']=None; append(db,'check:'+a.name,state); print(json.dumps(e,indent=2)); return 0 if e['status']=='passed' else 2
        if a.cmd=='review':
            reviewer=require_text(a.reviewer,'reviewer'); note=require_text(a.note,'note')
            if reviewer.casefold()==state['plan']['implementer'].casefold(): raise Blocked('Reviewer label must differ from implementer; actual independence must be verified externally')
            if a.verdict=='pass' and checks_ready(state,snap): raise Blocked('; '.join(checks_ready(state,snap)))
            state['review']={'reviewer':reviewer,'verdict':a.verdict,'note':note,'snapshot':snap,'recorded_ns':time.time_ns()}; state['approval']=None; append(db,'review',state); print(json.dumps(state['review'],indent=2)); return 0
        if a.cmd=='approve':
            reasons=review_ready(state,snap)
            if reasons: raise Blocked('; '.join(reasons))
            state['approval']={'owner':require_text(a.owner,'owner'),'note':require_text(a.note,'note'),'snapshot':snap,'recorded_ns':time.time_ns()}; append(db,'approve',state); print(json.dumps(state['approval'],indent=2)); return 0
        r=report(state,snap,count,head); print(json.dumps(r,indent=2)); return 2 if a.cmd=='gate' and r['blockers'] else 0
    finally: db.close()

if __name__=='__main__':
    try: sys.exit(main())
    except (Blocked,OSError,ValueError,TypeError,sqlite3.Error) as e:
        print('LEF BLOCKED: '+str(e),file=sys.stderr); sys.exit(2)
