#!/usr/bin/env python3
"""LEF DIRECTOR: signed, bounded, persistent local task orchestration (Python 3.10+)."""
import argparse
import concurrent.futures as cf
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'engineering-control/scripts'))
from lef import Blocked, canon, digest, git, stable_snapshot

VERSION = '1.2.0'
ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z')
IMAGE = re.compile(r'[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}\Z')
ROLES = {'architect', 'forge', 'sentinel', 'auditor', 'medic', 'scholar', 'benchmark'}
BACKENDS = {'container', 'trusted-local', 'codex-readonly'}
OUTPUT_LIMIT = 256 * 1024


def ensure(condition, message):
    if not condition:
        raise Blocked(message)


def integer(v, low, high):
    return type(v) is int and low <= v <= high


def validate(p):
    ensure(isinstance(p, dict) and set(p) == {'title', 'max_parallel', 'budget_seconds', 'tasks'}, 'Invalid plan fields')
    ensure(isinstance(p['title'], str) and 0 < len(p['title']) <= 200, 'Invalid title')
    ensure(integer(p['max_parallel'], 1, 8) and integer(p['budget_seconds'], 1, 86400), 'Invalid resource budget')
    ensure(isinstance(p['tasks'], list) and 0 < len(p['tasks']) <= 200, 'Require 1–200 tasks')
    ids = set()
    for t in p['tasks']:
        ensure(isinstance(t, dict), 'Task must be object')
        base = {'id', 'role', 'backend', 'depends_on', 'timeout', 'attempts'}
        ensure(base <= set(t), 'Missing task fields')
        ensure(isinstance(t['id'], str) and ID.fullmatch(t['id']) and t['id'] not in ids, 'Invalid or duplicate task id')
        ids.add(t['id'])
        ensure(t['role'] in ROLES and t['backend'] in BACKENDS, 'Unknown role/backend')
        ensure(integer(t['timeout'], 1, 1800) and integer(t['attempts'], 1, 3), 'Invalid timeout or retry limit')
        d = t['depends_on']
        ensure(isinstance(d, list) and all(isinstance(x, str) for x in d) and len(d) == len(set(d)), 'Invalid dependencies')
        extra = {'prompt'} if t['backend'] == 'codex-readonly' else {'argv'} | ({'image'} if t['backend'] == 'container' else set())
        ensure(set(t) == base | extra, 'Unexpected task fields')
        if 'prompt' in t:
            ensure(isinstance(t['prompt'], str) and 0 < len(t['prompt']) <= 16000, 'Invalid prompt')
        else:
            a = t['argv']
            ensure(isinstance(a, list) and 0 < len(a) <= 128 and all(isinstance(x, str) and 0 < len(x) <= 8192 and '\0' not in x for x in a), 'Invalid argv')
        if 'image' in t:
            ensure(isinstance(t['image'], str) and IMAGE.fullmatch(t['image']), 'Container requires digest-pinned image')
    graph = {t['id']: set(t['depends_on']) for t in p['tasks']}
    ensure(all(d <= ids for d in graph.values()), 'Unknown dependency')
    remaining = dict(graph)
    while remaining:
        ready = {k for k, d in remaining.items() if not d}
        ensure(ready, 'Dependency cycle')
        remaining = {k: d-ready for k, d in remaining.items() if k not in ready}
    return p


def read_json(path):
    data = Path(path).read_bytes()
    ensure(len(data) <= 2 * 1024 * 1024, 'JSON exceeds size limit')
    return json.loads(data)


def run_cmd(argv, **kw):
    return subprocess.run(argv, timeout=15, capture_output=True, check=False, **kw)


def public_key(path):
    raw = Path(path).read_bytes()
    ensure(len(raw) <= 4096 and raw.startswith(b'-----BEGIN PUBLIC KEY-----'), 'Expected PEM public key, never a private key')
    r = run_cmd(['openssl', 'pkey', '-pubin', '-outform', 'DER'], input=raw)
    # Ed25519 SubjectPublicKeyInfo: fixed ASN.1 prefix and 32-byte key.
    ensure(r.returncode == 0 and len(r.stdout) == 44 and r.stdout.startswith(bytes.fromhex('302a300506032b6570032100')), 'Ed25519 public key required')
    return raw.decode('ascii'), digest(r.stdout)


def verify(key, payload, sig):
    ensure(len(sig) == 64, 'Invalid Ed25519 signature length')
    with tempfile.TemporaryDirectory(prefix='lef-signature-') as d:
        p = Path(d)
        (p/'public.pem').write_text(key, encoding='ascii')
        (p/'message').write_bytes(payload)
        (p/'signature').write_bytes(sig)
        r = run_cmd(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', str(p/'public.pem'), '-rawin', '-in', str(p/'message'), '-sigfile', str(p/'signature')])
        ensure(r.returncode == 0, 'Signature verification failed')


@contextlib.contextmanager
def writer_lock(directory):
    with (directory/'writer.lock').open('a+b') as f:
        try:
            if os.name == 'nt':
                import msvcrt
                f.seek(0); f.write(b'0'); f.flush(); f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            raise Blocked('Another DIRECTOR writer is active') from e
        yield


def connect(directory):
    db = sqlite3.connect(directory/'director.sqlite3', timeout=5)
    db.execute('CREATE TABLE IF NOT EXISTS journal (seq INTEGER PRIMARY KEY, event TEXT, state BLOB, prev TEXT, hash TEXT)')
    db.commit()
    return db


def load(db):
    state, head, n = None, '0'*64, 0
    for seq, event, raw, prev, h in db.execute('SELECT seq,event,state,prev,hash FROM journal ORDER BY seq'):
        ensure(seq == n+1 and prev == head and h == digest(canon([seq,event,raw.decode(),prev])), 'DIRECTOR ledger integrity failure')
        state, head, n = json.loads(raw), h, seq
    return state, head, n


def save(db, state, event):
    _, head, n = load(db)
    raw = canon(state)
    h = digest(canon([n+1,event,raw.decode(),head]))
    db.execute('INSERT INTO journal VALUES (?,?,?,?,?)', (n+1,event,raw,head,h))
    db.commit()


def request(state, purpose):
    base = {'schema':'lef-director-approval-v1','purpose':purpose,'run_id':state['run_id'],'snapshot':state['snapshot'],'plan_sha256':digest(canon(state['plan'])),'owner_key_sha256':state['owner_fingerprint'],'reviewer_key_sha256':state['reviewer_fingerprint']}
    if purpose in {'review', 'release'}:
        base['evidence_sha256'] = digest(canon(state['results']))
    if purpose == 'release':
        base['review_signature_sha256'] = digest(bytes.fromhex(state['review_signature']))
    return canon(base)


def validate_auth(state, purpose):
    sig = state.get(purpose+'_signature')
    ensure(sig, 'Missing '+purpose+' signature')
    verify(state['reviewer_key'] if purpose == 'review' else state['owner_key'], request(state,purpose), bytes.fromhex(sig))


def completed(state):
    return all(x['status'] == 'passed' for x in state['results'].values())


def ready_tasks(state):
    return [t for t in state['plan']['tasks'] if state['results'][t['id']]['status'] in {'pending','retry'} and all(state['results'][x]['status']=='passed' for x in t['depends_on'])]


def stage(root, dest):
    """Copy Git-visible regular files, excluding Git metadata and ignored files."""
    paths = git(root,'ls-files','-z','--cached','--others','--exclude-standard').split(b'\0')
    total = 0
    for raw in sorted(set(paths)-{b''}):
        rel = Path(os.fsdecode(raw)); src = root/rel
        ensure(not rel.is_absolute() and not any(x in {'..','.git'} for x in rel.parts), 'Unsafe staged path')
        ensure(src.parent.resolve().is_relative_to(root) and not any(x.is_symlink() for x in src.parents if x != root and x.is_relative_to(root)), 'Unsafe staged ancestor')
        try: st = src.lstat()
        except FileNotFoundError: continue
        ensure(stat.S_ISREG(st.st_mode), 'DIRECTOR staging refuses symlinks and special files')
        total += st.st_size
        ensure(total <= 256*1024*1024, 'Project staging exceeds 256 MiB')
        out = dest/rel; out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src,out); out.chmod(0o755 if st.st_mode & 0o111 else 0o644)


def clean_env(home):
    env = {k:os.environ[k] for k in ('PATH','SYSTEMROOT','WINDIR','PATHEXT','LANG','LC_ALL') if k in os.environ}
    env.update(HOME=str(home), USERPROFILE=str(home), TMPDIR=str(home), TEMP=str(home), TMP=str(home), PYTHONDONTWRITEBYTECODE='1')
    return env


def stop_group(proc):
    # POSIX process groups are best effort, not a security boundary; detached children can escape.
    try: os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError: pass


def bounded(argv, cwd, env, timeout, stdin=None):
    started = time.monotonic(); buf = bytearray(); over = threading.Event()
    if os.name != 'posix':
        return {'outcome':'unsupported-platform','exit_code':None,'duration_seconds':0,'output_bytes':0,'output_sha256':digest(b'')}
    code = None; status = 'launch-error'
    with tempfile.TemporaryFile() as input_file:
        if stdin is not None: input_file.write(stdin); input_file.seek(0)
        try:
            proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=input_file if stdin is not None else subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True, shell=False)
        except OSError:
            proc = None
        if proc is not None:
            def drain():
                try:
                    while True:
                        data = proc.stdout.read1(8192)
                        if not data: break
                        room = OUTPUT_LIMIT-len(buf); buf.extend(data[:room])
                        if len(data)>room: over.set(); break
                except OSError: pass
            reader = threading.Thread(target=drain, daemon=True); reader.start()
            try:
                deadline = started+timeout
                while proc.poll() is None and not over.is_set() and time.monotonic()<deadline:
                    time.sleep(.02)
                if over.is_set(): status='output-limit'
                elif proc.poll() is None: status='timeout'
                else: code=proc.returncode; status='passed' if code==0 else 'failed'
            finally:
                stop_group(proc); proc.wait(timeout=5); reader.join(timeout=2)
                if reader.is_alive(): status='output-incomplete'
                else: proc.stdout.close()
            if over.is_set(): status='output-limit'
    return {'outcome':status,'exit_code':code,'duration_seconds':round(time.monotonic()-started,3),'output_bytes':len(buf),'output_sha256':digest(buf)}


def run_task(task, staged, allow_local, allow_codex):
    t = task; backend=t['backend']; container_name=None
    with tempfile.TemporaryDirectory(prefix='lef-task-') as tmp:
        tmp=Path(tmp); work=tmp/'workspace'; shutil.copytree(staged,work); home=tmp/'home'; home.mkdir()
        env=clean_env(home); stdin=None
        if backend=='trusted-local':
            ensure(allow_local, 'Trusted-local execution requires explicit opt-in'); argv=t['argv']
        elif backend=='codex-readonly':
            ensure(allow_codex, 'Codex may send source to its configured provider: explicit opt-in required')
            # Only this backend uses the operator's Codex credentials/configuration.
            env=dict(os.environ)
            argv=['codex','--ask-for-approval','never','exec','--json','--sandbox','read-only','--skip-git-repo-check','-']
            stdin=('Role: '+t['role']+'\nRead-only task. Do not publish or modify anything.\n'+t['prompt']).encode()
        else:
            container_name='lef-'+uuid.uuid4().hex
            argv=['docker','run','--rm','--name',container_name,'--pull','never','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','64','--memory','512m','--cpus','1','--user','65534:65534','--mount',f'type=bind,source={work},target=/workspace,readonly','--tmpfs','/tmp:rw,noexec,nosuid,size=64m','--workdir','/workspace','--entrypoint',t['argv'][0],t['image'],*t['argv'][1:]]
            # Docker client configuration may be needed for the operator's selected daemon.
            env=dict(os.environ)
        try:
            result=bounded(argv,work,env,t['timeout'],stdin)
        finally:
            if container_name and os.name=='posix' and shutil.which('docker'):
                try: run_cmd(['docker','rm','-f',container_name])
                except (OSError,subprocess.TimeoutExpired): pass
        return result


def run_schedule(db, state, root, allow_local, allow_codex):
    ensure(os.name=='posix', 'Execution qualification is currently POSIX-only; Windows use WSL')
    validate_auth(state,'execute')
    ensure(stable_snapshot(root)==state['snapshot'] and not state.get('invalidated'), 'Source changed; start a new signed run')
    backends={t['backend'] for t in state['plan']['tasks']}
    ensure('trusted-local' not in backends or allow_local, 'Plan requires --allow-trusted-local')
    ensure('codex-readonly' not in backends or allow_codex, 'Plan requires --allow-codex-provider')
    ensure('container' not in backends or shutil.which('docker'), 'Docker backend unavailable; no fallback')
    ensure('codex-readonly' not in backends or shutil.which('codex'), 'Codex CLI unavailable; no fallback')
    interrupted=False
    for item in state['results'].values():
        if item['status']=='running': item['status']='interrupted'; interrupted=True
    if interrupted:
        save(db,state,'interrupted'); raise Blocked('Interrupted tasks require a new signed run; no blind replay')
    ensure(not any(x['status']=='interrupted' for x in state['results'].values()), 'Interrupted run; start a new signed run')
    with tempfile.TemporaryDirectory(prefix='lef-stage-') as d:
        staged=Path(d); stage(root,staged)
        ensure(stable_snapshot(root)==state['snapshot'], 'Source changed during staging')
        with cf.ThreadPoolExecutor(max_workers=state['plan']['max_parallel']) as pool:
            active={}
            while True:
                for t in ready_tasks(state):
                    if len(active)>=state['plan']['max_parallel']: break
                    # Native tasks never overlap any other task; they lack an OS sandbox.
                    if active and (t['backend']=='trusted-local' or any(x['backend']=='trusted-local' for x in active.values())): continue
                    if state['reserved_seconds']+t['timeout']>state['plan']['budget_seconds']: continue
                    item=state['results'][t['id']]; item['status']='running'; item['attempt_count']+=1; state['reserved_seconds']+=t['timeout']
                    state['review_signature']=None; state['release_signature']=None
                    save(db,state,'launch:'+t['id'])
                    active[pool.submit(run_task,t,staged,allow_local,allow_codex)]=t
                if not active: break
                done,_=cf.wait(active,return_when=cf.FIRST_COMPLETED)
                for f in done:
                    t=active.pop(f); item=state['results'][t['id']]
                    try: result=f.result()
                    except Exception as e: result={'outcome':'runner-error','error_type':type(e).__name__}
                    item['attempts'].append(result)
                    outcome=result['outcome']
                    item['status']='passed' if outcome=='passed' else ('retry' if item['attempt_count']<t['attempts'] and outcome in {'failed','timeout'} else 'failed')
                    save(db,state,'result:'+t['id'])
                if stable_snapshot(root)!=state['snapshot']:
                    # Wait for already launched tasks, but do not launch further work.
                    state['invalidated']=True; save(db,state,'source-changed'); break
    return state


def status(state, root, head):
    current=stable_snapshot(root)==state['snapshot'] and not state.get('invalidated')
    reasons=[]
    if not current: reasons.append('source changed')
    if not completed(state): reasons.append('tasks incomplete or failed')
    for purpose in ('execute','review','release'):
        try: validate_auth(state,purpose)
        except (Blocked,OSError,ValueError,TypeError,KeyError,subprocess.TimeoutExpired): reasons.append(purpose+' signature missing or invalid')
    results=state['results']; failed=[k for k,v in results.items() if v['status'] in {'failed','interrupted'}]
    pending=[k for k,v in results.items() if v['status'] in {'pending','retry'}]
    suggestions=[]
    if failed: suggestions.append('Diagnose failed tasks: '+', '.join(failed)+'. Review checks; never weaken acceptance criteria. Create a new signed plan for corrective changes.')
    if pending and not ready_tasks(state): suggestions.append('Resolve failed or unfinished prerequisite tasks.')
    if pending and ready_tasks(state) and all(state['reserved_seconds']+t['timeout']>state['plan']['budget_seconds'] for t in ready_tasks(state)): suggestions.append('Budget exhausted; owner must authorize a new plan.')
    return {'version':VERSION,'run_id':state['run_id'],'title':state['plan']['title'],'elapsed_seconds':round(max(0,time.time()-state['started']),2),'reserved_task_seconds':state['reserved_seconds'],'budget_seconds':state['plan']['budget_seconds'],'completed_tasks':sum(x['status']=='passed' for x in results.values()),'total_tasks':len(results),'source_current':current,'results':results,'recommendations':suggestions,'gate':'blocked' if reasons else 'qualified','blockers':reasons,'ledger_head':head,'note':'Task exit status is not proof of correctness. Codex responses are not independent verification. Qualification is for this signed plan only; no deployment.'}


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--project',default='.'); p.add_argument('--version',action='version',version=VERSION)
    sub=p.add_subparsers(dest='cmd',required=True)
    q=sub.add_parser('init'); q.add_argument('--plan',required=True); q.add_argument('--owner-public-key',required=True); q.add_argument('--reviewer-public-key',required=True); q.add_argument('--replace',action='store_true')
    q=sub.add_parser('request'); q.add_argument('purpose',choices=['execute','review','release']); q.add_argument('--out',required=True)
    q=sub.add_parser('authorize'); q.add_argument('purpose',choices=['execute','review','release']); q.add_argument('--signature',required=True)
    q=sub.add_parser('run'); q.add_argument('--allow-trusted-local',action='store_true'); q.add_argument('--allow-codex-provider',action='store_true')
    for c in ('status','gate'): sub.add_parser(c)
    q=sub.add_parser('audit'); q.add_argument('--expected-head')
    a=p.parse_args(); root=Path(os.fsdecode(git(Path(a.project),'rev-parse','--show-toplevel').rstrip(b'\n'))).resolve(); gd=Path(os.fsdecode(git(root,'rev-parse','--absolute-git-dir').rstrip(b'\n')))
    directory=gd/'lef-director'; ensure(not directory.is_symlink(),'Unsafe director directory'); directory.mkdir(mode=0o700,exist_ok=True)
    ensure(not any((directory/x).is_symlink() for x in ('writer.lock','director.sqlite3')), 'Unsafe director state path')
    lock=contextlib.nullcontext() if a.cmd in {'status','gate','audit','request'} else writer_lock(directory)
    with lock, contextlib.closing(connect(directory)) as db:
        s,head,n=load(db)
        if a.cmd=='audit':
            ensure(not a.expected_head or a.expected_head==head,'External anchor mismatch'); print(json.dumps({'events':n,'head':head,'integrity':'valid'})); return 0
        if a.cmd=='init':
            ensure(not s or a.replace,'Active run exists; use --replace to supersede it')
            plan=validate(read_json(a.plan)); owner,of=public_key(a.owner_public_key); reviewer,rf=public_key(a.reviewer_public_key); ensure(of!=rf,'Owner and reviewer must have different keys')
            s={'run_id':uuid.uuid4().hex,'snapshot':stable_snapshot(root),'plan':plan,'owner_key':owner,'owner_fingerprint':of,'reviewer_key':reviewer,'reviewer_fingerprint':rf,'started':time.time(),'reserved_seconds':0,'execute_signature':None,'review_signature':None,'release_signature':None,'results':{t['id']:{'status':'pending','attempt_count':0,'attempts':[]} for t in plan['tasks']}}
            save(db,s,'init'); print(json.dumps({'run_id':s['run_id'],'plan':plan,'owner_fingerprint':of,'reviewer_fingerprint':rf},indent=2)); return 0
        ensure(s,'Initialize a plan first')
        if a.cmd in {'request','authorize'}:
            ensure(stable_snapshot(root)==s['snapshot'] and not s.get('invalidated'),'Source changed')
            if a.purpose in {'review','release'}:
                validate_auth(s,'execute'); ensure(completed(s),'All tasks must pass before review/release')
            if a.purpose=='release': validate_auth(s,'review')
            payload=request(s,a.purpose)
            if a.cmd=='request':
                with Path(a.out).open('xb') as f: f.write(payload)
                print(json.dumps({'request_sha256':digest(payload),'purpose':a.purpose})); return 0
            sig=Path(a.signature).read_bytes(); verify(s['reviewer_key'] if a.purpose=='review' else s['owner_key'],payload,sig)
            s[a.purpose+'_signature']=sig.hex()
            if a.purpose=='review': s['release_signature']=None
            save(db,s,'authorize:'+a.purpose)
        if a.cmd=='run': run_schedule(db,s,root,a.allow_trusted_local,a.allow_codex_provider)
        s,head,_=load(db); r=status(s,root,head); print(json.dumps(r,indent=2))
        return 2 if (a.cmd=='gate' and r['gate']!='qualified') or (a.cmd=='run' and not completed(s)) else 0


if __name__=='__main__':
    try: sys.exit(main())
    except (Blocked,OSError,ValueError,TypeError,KeyError,sqlite3.Error,subprocess.SubprocessError) as e:
        print('DIRECTOR BLOCKED: '+str(e),file=sys.stderr); sys.exit(2)
