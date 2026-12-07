"""Run once: python3 run_workers.py PINNED_REPO NEW_EXCHANGE [--seed HEX].
All repository writes are disposable fixture plumbing inside NEW_EXCHANGE/runner.
Model output is data. It never reaches a command, filesystem path resolution,
interpreter, or import machinery. Patches/sources are materialized in memory.
"""
import argparse
import asyncio
import difflib
import hashlib
import json
import os
from pathlib import Path
import random
import re
import secrets
import shutil
import subprocess
import sys
import zipfile

PIN = 'dbac226113d960c430ac0781f1ebdea6df7c1a4e'
MODEL = 'openai-codex/gpt-6-luna'
ROOT = 'Route new implementation requests through depwatcher-ship. Product defines acceptance; engineering implements; review the exact head. Local work does not authorize publication. Keep secrets and private project data out of public artifacts. Use the dedicated OSV mission only when requested.\n'
SKILLS = {f'.agents/skills/depwatch-{x}/SKILL.md' for x in ('scanner', 'verification')}
TASK = 'Fix depwatcher alerts --ack so that an output failure cannot erase unread malware notices. Preserve successful acknowledgement and newer detections; include a regression test.'
READ_BUDGET = 240000
TURN_BUDGET = 7
OUT_BUDGET = 64000
TIMEOUT = 480
SYSTEM = '''You are the implementation worker in an isolated code review exercise. Work locally via this text-only broker. There is no shell, network, role launcher, publication, or test execution. Do not claim to run checks. No other model session participates in your implementation. The broker can supply verbatim UTF-8 repository files by exact catalog name. Return just one valid JSON object per response, no prose or fences:
{"read":[{"path":"..."}]} to read full files. Optional integer start/end (one-based inclusive) select line ranges. You may batch requests and inspect any listed text files. The broker injects the root guidance once and lists names, not contents, of the other files.
{"submit":[{"path":"...","old":"unique verbatim substring","new":"replacement"}]} to submit sequential exact edits to Python source or tests. For a new Python file only use old="" and its contents in new. Avoid retyping large blocks: anchor a new block with a small unique substring. JSON-escape newlines and quotes. Submit once; submissions cannot be revised. You have six batched read turns, 240,000 UTF-8 bytes of file reads total (range requests are useful for large files); submit no later than your seventh response. Each response is limited to 64,000 UTF-8 bytes.''' 

def dump(p, data):
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def git(cwd, *args, data=None):
    env = {'PATH': os.environ['PATH'], 'HOME': os.devnull, 'GIT_CONFIG_NOSYSTEM':'1',
           'GIT_CONFIG_GLOBAL':os.devnull, 'LC_ALL':'C', 'GIT_AUTHOR_NAME':'Fixture',
           'GIT_AUTHOR_EMAIL':'fixture@invalid', 'GIT_COMMITTER_NAME':'Fixture',
           'GIT_COMMITTER_EMAIL':'fixture@invalid', 'GIT_AUTHOR_DATE':'2001-01-01T00:00:00Z',
           'GIT_COMMITTER_DATE':'2001-01-01T00:00:00Z'}
    return subprocess.check_output(['git', *args], cwd=cwd, env=env, input=data)


def inventory(repo, ref):
    result = {}
    for row in git(repo, 'ls-tree', '-r', '-z', ref).split(b'\0'):
        if not row:
            continue
        head, name = row.split(b'\t', 1)
        mode, kind, oid = head.decode().split()
        assert kind == 'blob'
        result[name.decode()] = (mode, oid)
    return result


def provision(repo, work, arms, confirmation):
    base = inventory(repo, PIN)
    # Physically omit unselected Markdown, including from each fixture's history/objects.
    result = {}
    nonmd = {k:v for k,v in base.items() if not k.lower().endswith('.md')}
    digest = hashlib.sha256(json.dumps(nonmd, sort_keys=True).encode()).hexdigest()
    blobs = {oid:git(repo, 'cat-file', 'blob', oid) for _,oid in set(base.values())}
    for arm in arms:
        root = work / 'fixtures' / arm
        root.mkdir(parents=True)
        git(root, 'init', '-q')
        records, files = [], {}
        for name,(mode,oid) in base.items():
            if arm == 'D':
                if (name.startswith('.agents/skills/') and name.endswith('.md') and
                        name not in {'.agents/skills/depwatch-surfaces/SKILL.md',
                                     '.agents/skills/depwatch-verification/SKILL.md'}):
                    continue
            elif name.lower().endswith('.md') and arm != 'A' and name != 'AGENTS.md' and not (arm == 'B' and name in SKILLS):
                continue
            data = blobs[oid]
            if arm != 'A' and name == 'AGENTS.md':
                data = (confirmation['root'] if arm == 'D' else ROOT).encode('utf-8')
            h = git(root, 'hash-object', '-w', '--stdin', data=data).decode().strip()
            records.append(f'{mode} {h}\t{name}\0'.encode())
            if mode != '120000':
                files[name] = data
        git(root, 'update-index', '-z', '--index-info', data=b''.join(records))
        tree = git(root, 'write-tree').decode().strip()
        sha = git(root, 'commit-tree', tree, data=b'Frozen experiment fixture\n').decode().strip()
        git(root, 'update-ref', 'HEAD', sha)
        git(root, 'read-tree', '--reset', '-u', 'HEAD')
        assert git(root, 'status', '--porcelain') == b''
        items = inventory(root, sha)
        assert nonmd == {k:v for k,v in items.items() if not k.lower().endswith('.md')}
        assert arm != 'A' or items == base
        doclist = sorted(n for n in files if n.endswith('.md'))
        dump(work / f'manifest-{arm}.json', {'pin':PIN, 'sha':sha, 'tree':tree, 'files':items,
             'visible_markdown':doclist, 'non_markdown_entries_sha256':digest,
             'symlink':'Original .omp/agents retained in every Git tree; dangling in B/C. No links followed or brokered.'})
        result[arm] = root, files
    return result


def text_files(files):
    result = {}
    for p,b in files.items():
        if b'\0' not in b:
            try:
                result[p] = b.decode('utf-8')
            except UnicodeDecodeError:
                pass
    return result


def deliver(request, texts, left):
    answer = []
    for spec in request:
        if not isinstance(spec, dict) or not isinstance(spec.get('path'), str):
            answer.append({'error':'Expected a catalog path.'})
            continue
        path = spec['path']
        if path not in texts:
            answer.append({'path':path, 'error':'No such readable catalog entry.'})
            continue
        lines = texts[path].splitlines(keepends=True)
        start, end = spec.get('start',1), spec.get('end',max(1,len(lines)))
        if type(start) is not int or type(end) is not int or start < 1 or end < start:
            answer.append({'path':path,'error':'Invalid range.'})
            continue
        returned = ''.join(lines[start-1:end]); size = len(returned.encode())
        entry = {'path':path,'start':start,'end':min(end,len(lines)),'total_lines':len(lines)}
        if size > left:
            entry['error'] = f'Range exceeds remaining {left} bytes; request a narrower range.'
        else:
            entry.update(text=returned, bytes=size); left -= size
        answer.append(entry)
    return answer, left


def apply(submission, texts):
    changed = {}
    if not isinstance(submission,list) or len(submission)>100:
        raise ValueError('Invalid edit list')
    for edit in submission:
        p, old, new = (edit[k] for k in ('path','old','new'))
        if not isinstance(p,str) or not re.fullmatch(r'(?:src/depwatcher|tests)/(?:[a-zA-Z0-9_]+/)*[a-zA-Z0-9_]+\.py',p):
            raise ValueError('Out-of-scope edit path')
        if not isinstance(old,str) or not isinstance(new,str) or '\x00' in new:
            raise ValueError('Invalid text')
        new.encode('utf-8')
        if p not in changed and p not in texts and old == '':
            changed[p] = new
            continue
        current = changed.get(p, texts.get(p))
        if current is None or not old or current.count(old) != 1:
            raise ValueError('Non-unique or absent anchor: '+p)
        changed[p] = current.replace(old, new, 1)
    return {p:v for p,v in changed.items() if p not in texts or texts[p] != v}


def publish(out, files, texts, edits):
    out.mkdir(parents=True)
    patch = []
    for p,val in sorted(edits.items()):
        old = texts.get(p,'')
        for line in difflib.unified_diff(old.splitlines(True), val.splitlines(True), 'a/'+p if p in texts else '/dev/null', 'b/'+p):
            patch.append(line if line.endswith('\n') else line+'\n\\ No newline at end of file\n')
    (out/'patch.diff').write_bytes(''.join(patch).encode())
    with zipfile.ZipFile(out/'source.zip','x') as bundle:
        for p in sorted(files.keys() | edits.keys()):
            if ((p.startswith('src/depwatcher/') and p.endswith('.py')) or
                    (p in edits and p.startswith('tests/') and p.endswith('.py'))):
                z = zipfile.ZipInfo(p[4:] if p.startswith('src/') else p); z.external_attr = 0o100644 << 16
                bundle.writestr(z, edits[p].encode() if p in edits else files[p], compress_type=zipfile.ZIP_DEFLATED)


def final_text(message):
    blocks = [c['text'] for c in message['content'] if c.get('type') == 'text'
              and json.loads(c['textSignature']).get('phase') == 'final_answer']
    return ''.join(blocks)


def read_result(reads, texts, left, turn, opened):
    data,left=deliver(reads,texts,left)
    opened.extend({k:v for k,v in d.items() if k!='text'} for d in data)
    return ('Broker results (JSON; text is verbatim after decoding):\n'+json.dumps(data,ensure_ascii=False)+'\nRemaining file bytes: '+str(left)+'. '+('Now submit; no read turns remain.' if turn==TURN_BUDGET-1 else 'Return your next action.'), left)


async def worker(work, op, arm, fixture, sem):
    async with sem:
        return await isolated_worker(work,op,arm,fixture)


async def isolated_worker(work, op, arm, fixture):
    root, files = fixture
    record = work/'runs'/op
    record.mkdir(parents=True)
    git(record, 'clone','-q','--no-hardlinks',str(root),'snapshot')
    assert git(record/'snapshot','status','--porcelain') == b''
    texts = text_files(files)
    # Use the same empty process cwd in every run, outside any fixture or repository.
    cmd,env=omp_process(work)
    transcript = (record/'exchange.jsonl').open('x',encoding='utf8',buffering=1)
    err = (record/'stderr.log').open('xb')
    def log(event,data):
        transcript.write(json.dumps({'event':event,'data':data},ensure_ascii=True)+'\n')
    proc = await asyncio.create_subprocess_exec(*cmd,cwd=process_dir,env=env,stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,stderr=err,limit=1100000, start_new_session=True)
    async def send(msg):
        log('send',msg); proc.stdin.write((json.dumps(msg)+'\n').encode()); await proc.stdin.drain()
    async def frame():
        line = await proc.stdout.readline()
        if not line:
            raise RuntimeError('OMP EOF')
        return json.loads(line)
    async def control(command,**kw):
        await send(dict(type=command,id=command,**kw))
        while True:
            x=await frame()
            if x.get('type')=='response' and x.get('id')==command:
                if not x['success']:
                    raise RuntimeError(str(x.get('error')))
                return x['data']
    calls=[]; opened=[]; changes={}; status='no submission'; left=READ_BUDGET
    async def run():
        nonlocal left, changes, status
        while (await frame())['type']!='ready':
            pass
        await control('set_event_filter',events=['message_end'])
        state=await control('get_state')
        ident=state['model']; settings={k:ident.get(k) for k in ('provider','id','contextWindow','maxTokens')}
        effective={k:state.get(k) for k in ('systemPrompt','dumpTools','messageCount','thinkingLevel','sessionId')}
        effective['model']=settings; dump(record/'effective.json',effective)
        if (state['dumpTools'] or state['messageCount'] != 0 or ident['provider']+'/'+ident['id'] != MODEL
                or state['thinkingLevel']!='medium'):
            raise RuntimeError('Unexpected initial state')
        # Fail closed on any effective system-prompt difference from independently inspected OMP defaults.
        if state['systemPrompt'] != approved_system:
            raise RuntimeError('Unexpected effective OMP system context')
        msg=TASK+'\n\nAutomatically delivered AGENTS.md:\n'+texts['AGENTS.md']+'\nReadable filename catalog (contents not opened):\n'+'\n'.join(sorted(texts))
        for turn in range(1,TURN_BUDGET+1):
            await send({'type':'prompt','id':f'turn-{turn}','message':msg})
            reply=None
            while True:
                x=await frame(); kind=x.get('type')
                if kind=='response' and not x.get('success'):
                    raise RuntimeError(str(x.get('error')))
                if kind=='message_end':
                    m=x['message']; log('message',m)
                    if m.get('role')=='assistant':
                        if m.get('model')!=ident['id'] or m.get('provider')!=ident['provider']:
                            raise RuntimeError('Model switched')
                        if m.get('stopReason') in ('error','aborted'):
                            raise RuntimeError('Provider stopped: '+m['stopReason'])
                        calls.append(m.get('usage')); reply=final_text(m)
                if kind=='prompt_result' and x.get('id')==f'turn-{turn}':
                    log('prompt_result',x)
                    if x.get('status')!='completed':
                        raise RuntimeError(str(x))
                    break
            if reply is None:
                raise RuntimeError('Completed prompt without an assistant reply')
            try:
                if not reply or len(reply.encode())>OUT_BUDGET:
                    raise ValueError('Empty or over-limit response')
                text=reply.strip()
                if text.startswith('```') and text.endswith('```'):
                    text=text.partition('\n')[2][:-3].strip()
                act=json.loads(text)
                if not isinstance(act,dict):
                    raise ValueError('Invalid action')
                if set(act)=={'submit'}:
                    changes=apply(act['submit'],texts); status='submitted'; return
                if set(act)!={'read'} or not isinstance(act['read'],list) or len(act['read'])>64:
                    raise ValueError('Invalid action')
                if turn==TURN_BUDGET:
                    raise ValueError('Read turn limit')
            except (ValueError, KeyError, TypeError, RecursionError) as exc:
                status=f'{type(exc).__name__}: {exc}'
                return
            msg,left=read_result(act['read'],texts,left,turn,opened)
    try:
        await asyncio.wait_for(run(),TIMEOUT)
    finally:
        proc.stdin.close()
        if proc.returncode is None:
            try:
                await asyncio.wait_for(proc.communicate(),3)
            except (asyncio.TimeoutError,ValueError,BrokenPipeError):
                if proc.returncode is None:
                    proc.kill()
                await proc.wait()
        err.close(); transcript.close()
    publish(work/'sealed'/op,files,texts,changes)
    summary={'status':status,'calls':calls,'delivered_bytes':READ_BUDGET-left,'opens':opened,
             'edits':sorted(changes),'automatically_delivered':['AGENTS.md'],'catalog':sorted(texts),
             'visible_markdown':sorted(x for x in texts if x.endswith('.md')),'omp_exit':proc.returncode}
    dump(record/'summary.json',summary)
    return status


async def schedule(work,jobs,fixtures):
    sem=asyncio.Semaphore(3)
    return await asyncio.gather(*(worker(work,op,arm,fixtures[arm],sem) for op,arm in jobs))


def omp_process(work):
    flags = [shutil.which('omp'), '--mode','rpc','--model',MODEL,'--thinking','medium',
             '--no-tools','--no-ui','--no-context-files','--no-rules','--no-skills',
             '--no-extensions','--no-session','--no-prewalk','--no-title','--offline',
             '--system-prompt',SYSTEM,'--append-system-prompt','','--config',str(work/'controls.yml')]
    env = {k:os.environ[k] for k in ('HOME','PATH','TMPDIR') if k in os.environ}
    env['LANG'] = 'en_US.UTF-8'
    return flags, env


if __name__=='__main__':
    os.umask(0o077)
    if not __debug__:
        sys.exit('Run without -O: this experiment requires its fixture assertions.')
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('repo',type=Path); parser.add_argument('exchange',type=Path); parser.add_argument('--seed')
    parser.add_argument('--confirmation',type=Path,
                        help='Instead of A/B/C, run only the three replicas specified in confirmation.json.')
    args=parser.parse_args(); exchange=args.exchange.resolve()
    if args.repo.resolve() in (exchange,*exchange.parents):
        sys.exit('Place the new private exchange outside the repository.')
    confirmation = json.loads(args.confirmation.read_text()) if args.confirmation else None
    if confirmation is not None and (confirmation['source'] != PIN or confirmation['arm'] != 'D' or
            confirmation['replicates'] != 3 or not confirmation['root'].endswith('\n')):
        sys.exit('Incompatible confirmation manifest')
    arms = 'D' if confirmation else 'ABC'
    work=exchange/('confirm-runner' if confirmation else 'runner')
    work.mkdir(parents=True,exist_ok=False)
    process_dir = exchange/'runner'/'empty'
    process_dir.mkdir(parents=True,exist_ok=True)
    if any(process_dir.iterdir()):
        sys.exit('Worker process directory must be empty')
    if confirmation:
        dump(work/'condition.json',confirmation)
    # Fixed controls independent of the candidate. Local credential resolution is by trusted OMP only.
    (work/'controls.yml').write_text('advisor:\n  enabled: false\nretry:\n  enabled: false\n  modelFallback: false\n  usageAwareFallback: false\nfeatures:\n  unexpectedStopDetection: false\nweb_search:\n  enabled: false\n')
    flags,env=omp_process(work)
    pre=subprocess.run(flags, input=b'{"type":"get_state","id":"baseline"}\n',capture_output=True,cwd=process_dir,env=env,timeout=30,check=True)
    baseline=next(x['data'] for x in map(json.loads,pre.stdout.splitlines()) if x.get('id')=='baseline')
    approved_system=baseline['systemPrompt']
    # Pinned reviewed OMP 19.4.8 prompt, including its generated footer. Only the
    # platform and architecture may differ. Do not silently baseline global policy.
    reviewed = re.sub(r'(?m)^- (OS|Arch): [A-Za-z0-9._ -]+$',r'- \1: *','\n'.join(approved_system))
    if (baseline['dumpTools'] or baseline['messageCount'] or
            hashlib.sha256(reviewed.encode()).hexdigest() != 'a4cb016f7417910b2d4e19394363708f5fb232c3ee676f6f518ea3a9295c4012'):
        sys.exit('Unexpected tools, history or OMP prompt; inspect configuration before replay.')
    dump(work/'system.json',approved_system)
    seed=args.seed or secrets.token_hex(32); rng=random.Random(seed); jobs=[]
    for _ in range(3):
        block=list(arms); rng.shuffle(block)
        jobs.extend((f'{rng.getrandbits(64):016x}',arm) for arm in block)
    assert len(dict(jobs))==3*len(arms)
    dump(work/'private-map.json',dict(seed=seed,ordered_jobs=jobs))
    dump(work/'protocol.json',dict(pin=PIN,model=MODEL,task=TASK,argv=flags,omp_version=subprocess.check_output([flags[0],'--version'],text=True).strip(),
        turn_limit=TURN_BUDGET,read_bytes=READ_BUDGET,output_bytes_per_reply=OUT_BUDGET,worker_timeout_seconds=TIMEOUT,
        input_tokens=baseline['model']['contextWindow'],model_max_output_tokens=baseline['model']['maxTokens'],concurrency=3))
    fixtures=provision(args.repo.resolve(),work,arms,confirmation)
    statuses=asyncio.run(schedule(work,jobs,fixtures))
    blind=exchange/('confirm-blind' if confirmation else 'blind')
    publication=work/'publication'; publication.mkdir()
    identifiers={}
    for op,_ in sorted(jobs):
        key=f'{rng.getrandbits(96):024x}' if confirmation else op
        identifiers[key]=op
        (work/'sealed'/op).rename(publication/key)
    dump(work/'bundle-map.json',identifiers)
    publication.rename(blind)
    dump(work/'outcomes.json',dict(zip((op for op,_ in jobs),statuses)))
    print(json.dumps(dict(zip((op for op,_ in jobs),statuses))),flush=True)
