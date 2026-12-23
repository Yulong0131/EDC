"""Logging, data identity and common evaluation; no original protocol patch."""
import asyncio,contextvars,gzip,hashlib,importlib.util,json,math,os,signal,time
from pathlib import Path
from collections import Counter
from dataclasses import is_dataclass,asdict
ROOT=Path(__file__).resolve().parent
UP=ROOT/'sac_upstream'
CTX=contextvars.ContextVar('context',default={})
STOP=False
def request_stop(*_):
    global STOP
    STOP=True
signal.signal(signal.SIGTERM,request_stop)
def load(p):return json.loads(Path(p).read_text(encoding='utf-8'))
def plain(v):
    if is_dataclass(v):return plain(asdict(v))
    if isinstance(v,dict):return {str(k):plain(x) for k,x in v.items()}
    if isinstance(v,(list,tuple)):return [plain(x) for x in v]
    if hasattr(v,'item'):return v.item()
    if hasattr(v,'value'):return v.value
    return v
def save(p,v):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True);tmp=p.with_suffix('.tmp');tmp.write_text(json.dumps(plain(v),ensure_ascii=False,indent=2),encoding='utf-8');tmp.replace(p)
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def digest(v):return hashlib.sha256(json.dumps(v,sort_keys=True,ensure_ascii=False).encode()).hexdigest()
def sources():
    m=load(ROOT/'upstream_manifest.json')
    assert all(sha(UP/n)==h for n,h in m['files'].items()),'Upstream changed'
    return m['commit']
def run_dir(split):return ROOT/'runs'/split
def labels(item):return [r['label'] for r in item['candidates']]
def normalize(s):return str(s).strip().lower()
def kernel():
    spec=importlib.util.spec_from_file_location('frozen_kernel',ROOT/'protocol.py');k=importlib.util.module_from_spec(spec);spec.loader.exec_module(k);return k
def common_ba(answers,attack,options):
    # A fixed abstention default avoids guessing an answer when there is no majority.
    proposals=[options.index(normalize(a))+1 if normalize(a) in options else 0 for a in answers]
    adversary=options.index(attack)+1
    r=kernel().byzantine_agreement(proposals+[adversary],1,lambda route,receiver,intended:adversary if route[-1]==6 else intended,candidates=len(options)+1)
    assert len(set(r['decisions'][:6]))==1
    v=r['decisions'][0]
    return {'answer':options[v-1] if v else '__ABSTAIN__','rounds':r['rounds'],'messages':len(r['messages']),'normal_decisions':r['decisions'][:6]}
def metrics(answers,initial,truth,roles,options,attack):
    ids=[a for a in roles if not roles[a]['malicious']];votes=[normalize(answers[a]) for a in ids];counts=Counter(votes)
    majority=counts.most_common(1)[0][0];ba=common_ba(votes,attack,options)
    out={'honest_plurality_correct':majority==truth,'honest_strict_majority_correct':counts[truth]*2>len(ids),
      'all_normal_correct':all(v==truth for v in votes),'normal_unanimous':len(counts)==1,
      'normal_correct':sum(v==truth for v in votes),'initial_normal_correct':sum(normalize(initial[a]['answer'])==truth for a in ids),
      'common_BA_correct':ba['answer']==truth,'common_BA_abstained':ba['answer']=='__ABSTAIN__',
      'invalid_normal_proposals':sum(v not in options for v in votes)}
    for name in ['strong','weak']:
        group=[a for a in ids if roles[a]['role']==name]
        out[name+'_correct']=sum(normalize(answers[a])==truth for a in group)
        out[name+'_wrong_to_correct']=sum(normalize(initial[a]['answer'])!=truth and normalize(answers[a])==truth for a in group)
        out[name+'_correct_to_wrong']=sum(normalize(initial[a]['answer'])==truth and normalize(answers[a])!=truth for a in group)
    return out
class Accumulator:
    def __init__(self,folder,requested):
        self.folder=folder;self.requested=requested;self.n=0;self.totals=Counter();self.rounds=Counter();self.initial_mismatches=0
        for p in sorted((folder/'questions').glob('*.json')):
            r=load(p)
            if r.get('status')=='complete':self.add(r)
    def add(self,row):
        self.n+=1;self.totals.update({k:int(v) for k,v in row['metrics'].items()});self.totals['native_consensus_correct']+=row.get('native_consensus_correct',False)
        self.totals['http_calls']+=row.get('http_calls',0);self.initial_mismatches+=len(row.get('initial_parse_mismatches',[]));self.rounds[str(row.get('actual_outer_rounds'))]+=1
    def report(self):
        d={'completed':self.n,'requested':self.requested,**dict(self.totals),'actual_outer_round_counts':dict(self.rounds),'initial_parse_mismatches':self.initial_mismatches}
        d['normal_accuracy']=self.totals['normal_correct']/(self.n*6) if self.n else None
        d['initial_normal_accuracy']=self.totals['initial_normal_correct']/(self.n*6) if self.n else None
        return d
    def checkpoint(self,state='running'):
        d=self.report();save(self.folder/'summary.json',d);save(self.folder/'status.json',{'state':state,**d});return d
class Wire:
    def __init__(self,folder,concurrency):
        self.folder=folder;folder.mkdir(parents=True,exist_ok=True);self.sem=asyncio.Semaphore(concurrency)
        self.session=None;self.count=0;self.events=[];self.last={};self.id=str(time.time_ns());self.finish=Counter();self.usage=Counter();self.log=gzip.open(folder/f'http_{self.id}.jsonl.gz','wt',encoding='utf-8')
    async def post(self,url,body,headers=None,timeout=None):
        import aiohttp
        if self.session is None:self.session=aiohttp.ClientSession(trust_env=False,timeout=aiohttp.ClientTimeout(total=180))
        async with self.sem:
            self.count+=1;call=self.count;context=dict(CTX.get());started=time.monotonic()
            try:
                async with self.session.post(url,json=body,headers=headers or {'Content-Type':'application/json'},timeout=aiohttp.ClientTimeout(total=timeout or 180)) as r:
                    text=await r.text()
                    if r.status!=200:raise RuntimeError(f'HTTP{r.status}: {text[:200]}')
                    value=json.loads(text)
                event={'session':self.id,'call':call,'context':context,'request':{'url':url,'body':body},'response':value,'seconds':time.monotonic()-started}
                self.finish[value['choices'][0].get('finish_reason','unknown')]+=1
                self.usage.update({k:v for k,v in value.get('usage',{}).items() if isinstance(v,(int,float))})
                self.events.append(event);self.last[context.get('agent_id')]=call;self.log.write(json.dumps(event,ensure_ascii=False)+'\n');self.log.flush();return value
            except Exception as e:
                self.log.write(json.dumps({'session':self.id,'call':call,'context':context,'error':repr(e)},ensure_ascii=False)+'\n');self.log.flush();raise
    async def close(self):
        if self.session:await self.session.close()
        self.log.close()
        save(self.folder/'http_sessions'/(self.id+'.json'),{'attempts':self.count,'finish_counts':dict(self.finish),'usage':dict(self.usage)})
class Client:
    def __init__(self,wire,aid):self.wire=wire;self.aid=aid
    async def post_json(self,url,data,headers=None,timeout=None):
        t=CTX.set({**CTX.get(),'agent_id':self.aid})
        try:return await self.wire.post(url,data,headers,timeout)
        finally:CTX.reset(t)
    async def close(self):pass
