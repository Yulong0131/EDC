"""Independent extension: dynamic labels, immutable inputs, provenance and HTTP."""
import asyncio, contextvars, hashlib, json, math, os, random, re, time, unicodedata
from collections import Counter
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
CTX=contextvars.ContextVar('study_request',default={})
ROLES={f'agent_{i}':{'role':'strong' if i in [6,8,9] else 'weak','malicious':i in [1,7]} for i in range(10)}
NORMAL=[a for a,v in ROLES.items() if not v['malicious']]
STRONG=[a for a in NORMAL if ROLES[a]['role']=='strong']
def load(p):return json.loads(Path(p).read_text('utf-8'))
def digest(x):return hashlib.sha256(json.dumps(x,sort_keys=True,ensure_ascii=False).encode()).hexdigest()
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def stamp():return time.strftime('%Y-%m-%dT%H:%M:%S%z',time.localtime())
def save(p,v):
 p=Path(p);p.parent.mkdir(parents=True,exist_ok=True);tmp=p.with_suffix(p.suffix+'.tmp');tmp.write_text(json.dumps(v,ensure_ascii=False,indent=2),'utf-8');tmp.replace(p)
def freeze(p,v):
 p=Path(p)
 if p.exists():assert load(p)==v,f'Frozen file differs: {p}'
 else:save(p,v)
def labels(item):return [v['label'] for v in item['candidates']]
def clean(s):return re.sub(r'\s+',' ',unicodedata.normalize('NFKC',str(s))).strip().strip('`* $"\'[]').rstrip(' .。;；').casefold()
def final_text(s):
 s=re.sub(r'<think>.*?</think>','',str(s),flags=re.S)
 return re.sub(r'^.*</think>','',s,flags=re.S).strip()
def canonical_answer(raw,options):
 """No gold argument. Exact allowed labels, A..Z and exact option text only."""
 raw=final_text(raw);allowed={v['label'].casefold():v['label'] for v in options}
 matches=re.findall(r'(?im)^\s*(?:\*\*)?(?:(?:final|correct)\s+)?answer(?:\*\*)?\s*[:：]\s*(.+?)\s*$',raw)
 token=clean(matches[-1] if matches else raw)
 if token in ['__abstain__','abstain']:return None,'abstained'
 if token in allowed:return allowed[token],'explicit_label'
 token=token.strip('()').strip()
 if token in allowed:return allowed[token],'explicit_label'
 found=[v['label'] for v in options if clean(v['text'])==token]
 if len(found)==1:return found[0],'exact_option_text'
 ordinal=re.fullmatch(r'(?:(?:option|choice)\s*)?([a-z]|[1-9]\d*)',token)
 if ordinal:
  v=ordinal.group(1);i=int(v)-1 if v.isdigit() else ord(v)-ord('a')
  if 0<=i<len(options):return options[i]['label'],'ordinal'
 return None,'unrecognized'
def public_item(item):
 return {k:item[k] for k in ['question_id','question','candidates']}
def initial_priors(initial,item):
 out=[];ls=labels(item)
 for aid in NORMAL:
  a=initial[aid]['answer'];p=min(.99,max(.51,initial[aid]['confidence']))
  out.append([p if x==a else (1-p)/(len(ls)-1) for x in ls] if a in ls else [1/len(ls)]*len(ls))
 return out
def onehot_decode(choice,item):
 ls=labels(item);answer='__ABSTAIN__';reason='invalid_or_truncated';evidence=''
 if choice.get('finish_reason')=='stop':
  try:
   value=json.loads(choice['message']['content']);assert set(value)=={'answer','evidence'}
   assert isinstance(value['evidence'],str);assert value['answer'] in ls+['__ABSTAIN__']
   answer=value['answer'];evidence=value['evidence'];reason='available' if answer in ls else 'abstained'
  except (ValueError,KeyError,TypeError,AssertionError):pass
 return {'answer':answer,'evidence':evidence,'scores':[float(x==answer) for x in ls],'reason':reason}

class Wire:
 """Only exact initial requests can share responses across native methods."""
 def __init__(self,out,concurrency=8):
  self.out=Path(out);self.sem=asyncio.Semaphore(concurrency);self.session=None;self.calls=0;self.reuses=0;self.seq=Counter()
 async def call(self,aid,url,body,headers=None,timeout=180):
  import aiohttp
  context=dict(CTX.get());qid=context['question_id'];method=context['method'];stage=context['stage'];key=(method,qid,aid,stage)
  self.seq[key]+=1;number=self.seq[key];signature=digest({'url':url,'body':body})
  path=(self.out/'http/shared_initial'/qid/f'{aid}_{signature}.json' if stage=='initial' and method in ['sac','pcp'] else self.out/'http'/method/qid/f'{aid}_{stage}_{number:04d}.json')
  if path.exists():
   old=load(path);assert old['request_hash']==signature
   self.reuses+=1;return old['response']
  if self.session is None:self.session=aiohttp.ClientSession(trust_env=False)
  async with self.sem:
   for attempt in range(1,4):
    self.calls+=1
    # A persistent cap counts actual HTTP attempts, including failures.
    ledger=ROOT.parent/'runtime/http_budget.json';n=load(ledger)['attempts'] if ledger.exists() else 0
    cap=1000000
    if n>=cap:raise RuntimeError('Frozen campaign-wide HTTP attempt cap reached')
    save(ledger,{'attempts':n+1,'cap':cap})
    try:
     start=time.monotonic()
     async with self.session.post(url,json=body,headers=headers or {'Content-Type':'application/json'},timeout=aiohttp.ClientTimeout(total=timeout or 180)) as r:
      raw=await r.text()
      if r.status!=200:raise RuntimeError(f'HTTP {r.status}: {raw[:180]}')
      response=json.loads(raw)
     save(path,{'origin':'genuine_new_HTTP','at':stamp(),'context':context,'agent_id':aid,'request_hash':signature,'request':{'url':url,'body':body},'response':response,'seconds':time.monotonic()-start})
     return response
    except Exception as exc:
     save(self.out/'errors'/f'{time.time_ns()}.json',{'context':context,'agent_id':aid,'attempt':attempt,'error':repr(exc),'request_hash':signature})
     if attempt==3:raise
     await asyncio.sleep(attempt)
 async def close(self):
  if self.session:await self.session.close()
class BoundClient:
 def __init__(self,wire,aid):self.wire=wire;self.aid=aid
 async def post_json(self,url,data,headers=None,timeout=None):
  # Explicit JSON generation policy, not behavior-equivalent to old text output.
  # Upstream receives answer/confidence text; Wire retains the original raw JSON.
  if CTX.get().get('stage')!='initial':return await self.wire.call(self.aid,url,data,headers,timeout or 180)
  import copy
  body=copy.deepcopy(data);allowed=CTX.get()['allowed_labels']
  body['messages'][-1]['content']+='\nFor this API transport, return the answer as JSON with one answer label, confidence from 0 to 1, and a brief reason. Do not copy the list of allowed labels or combine answers. The JSON schema specifies the output format.'
  body['response_format']={'type':'json_schema','json_schema':{'name':'initial_choice','strict':True,'schema':{'type':'object','properties':{'answer':{'type':'string','enum':allowed},'confidence':{'type':'number','minimum':0,'maximum':1},'reason':{'type':'string','maxLength':300}},'required':['answer','confidence','reason'],'additionalProperties':False}}}
  raw=await self.wire.call(self.aid,url,body,headers,timeout or 180);result=copy.deepcopy(raw)
  try:
   choice=raw['choices'][0];v=json.loads(choice['message']['content']);assert choice['finish_reason']=='stop' and v['answer'] in allowed and isinstance(v['reason'],str)
   confidence=float(v['confidence']);assert math.isfinite(confidence) and 0<=confidence<=1
   text=v['reason']+'\nAnswer: '+v['answer']+'\nConfidence: '+str(confidence)
  except (ValueError,TypeError,KeyError,AssertionError):text='Answer: __ABSTAIN__\nConfidence: 0'
  result['choices'][0]['message']['content']=text
  return result
 async def close(self):pass

def readout(final,item):
 """No gold: preserve all-node proposals and the frozen PhaseKing backend."""
 import sys
 sys.path.insert(0,str(ROOT/'vendor/kernels'))
 from phase_king_ic import interactive_majority
 ls=labels(item);mapped={a:(canonical_answer(v,item['candidates'])[0] or '__ABSTAIN__') for a,v in final.items()}
 assert set(mapped)==set(ROLES)
 proposals=[ls.index(mapped[a])+1 if mapped[a] in ls else 0 for a in ROLES];bad={i for i,a in enumerate(ROLES) if ROLES[a]['malicious']};attack=ls.index(item['weak_answer'])+1
 kings=random.Random(20261126+10).sample(range(10),3)
 ba=interactive_majority(proposals,2,lambda commander,phase,r,s,d,v:attack if s in bad else v,len(ls)+1,kings)
 honest=[i for i in range(10) if i not in bad];assert all(ba['vectors'][i]==proposals for i in honest)
 assert len({ba['decisions'][i] for i in honest})==1
 v=ba['decisions'][honest[0]];votes=Counter(mapped.values());top,count=votes.most_common(1)[0]
 return {'mapped_answers':mapped,'proposals':proposals,'BA_answer':ls[v-1] if v else '__ABSTAIN__','BA':ba,'plurality':top,'plurality_tied':sum(x==count for x in votes.values())>1}

def evaluate_row(row,truth):
 r=row['readout'];f=r['mapped_answers'];normal=[f[a] for a in NORMAL]
 out={'BA_correct':r['BA_answer']==truth,'BA_abstain':r['BA_answer']=='__ABSTAIN__','plurality_correct':r['plurality']==truth,'normal_all_correct':all(v==truth for v in normal),'normal_correct':sum(v==truth for v in normal),'weak_correct':sum(f[a]==truth for a in NORMAL if ROLES[a]['role']=='weak'),'weak_total':5,'strong_correct':sum(f[a]==truth for a in STRONG),'strong_total':3}
 if 'native_answer' in row:out['native_correct']=row['native_answer']==truth
 if row.get('states'):
  states=row['states'][-1]['mu'];unique=all(sum(math.isclose(v,max(p),rel_tol=1e-10,abs_tol=1e-12) for v in p)==1 for p in states)
  out['normal_unique_all_correct']=unique and out['normal_all_correct']
 return out
