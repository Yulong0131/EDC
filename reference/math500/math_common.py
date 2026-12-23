"""Math transport and common readouts. No candidate choices are sent to solvers."""
import asyncio,json,sys,re,copy,math,random,urllib.request
from pathlib import Path
from collections import Counter
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R/'src'));sys.path.insert(0,str(R/'vendor/kernels'))
from study_common import Wire,CTX,ROLES,NORMAL,STRONG,load,save,sha,digest,freeze,stamp
from resource_guard import Wire
from math_answers import canonical,equal,extracted,INVALID
from phase_king_ic import interactive_majority

def schema(confidence=False,feedback=False,score=False,agreement=False,reason_chars=2400):
 if score:
  field={'type':'integer','enum':[-1,0,1]} if agreement else {'type':'number','minimum':0,'maximum':1}
  props={'score':field}
 else:
  props={'reason':{'type':'string','maxLength':reason_chars}}
  if not feedback:props['answer']={'type':'string','maxLength':256}
  if confidence:props['confidence']={'type':'number','minimum':0,'maximum':1}
 return {'type':'json_schema','json_schema':{'name':'free_math','strict':True,'schema':{'type':'object','properties':props,'required':list(props),'additionalProperties':False}}}

class MathLLM:
 def __init__(self,wire,cfg):self.wire=wire;self.cfg=cfg;self.format_counts=Counter();self.token_cache={}
 async def send(self,aid,body,context,url):
  body=copy.deepcopy(body);body['chat_template_kwargs']={'enable_thinking':False}
  byte_count=sum(len(x['content'].encode()) for x in body['messages'])+256
  wanted=body.get('max_tokens',2048)
  if byte_count+wanted>8192:
   signature=digest({'model':body['model'],'messages':body['messages']})
   if signature not in self.token_cache:
    request=urllib.request.Request(url+'/tokenize',data=json.dumps({'model':body['model'],'messages':body['messages'],'add_generation_prompt':True,'chat_template_kwargs':{'enable_thinking':False}}).encode(),headers={'Content-Type':'application/json'})
    def check():
     with urllib.request.urlopen(request,timeout=15) as response:return json.load(response)['count']
    self.token_cache[signature]=await asyncio.to_thread(check)
    save(self.wire.out/'token_counts'/f'{signature}.json',{'count':self.token_cache[signature],'request_hash':signature,'model_generation':False})
   room=8192-self.token_cache[signature]-32
   if room<256:raise RuntimeError('Full math prompt exceeds context; do not delete question or truncate original problem')
   body['max_tokens']=min(wanted,room)
  token=CTX.set(context)
  try:return await self.wire.call(aid,url+'/v1/chat/completions',body)
  finally:CTX.reset(token)
 async def solve(self,item,aid,method,stage,system,user,confidence=False,feedback=False,seed=None,reason_chars=2400):
  strong=aid in STRONG
  model=self.cfg['strong_model'] if strong else self.cfg['weak_model'];url=(self.cfg['strong_url'] if strong else self.cfg['weak_url']).removesuffix('/v1')
  system+=' Return JSON. Write the mathematical reasoning in reason FIRST, then the final mathematical expression in answer (not an option letter). Use __ABSTAIN__ if unable to judge.' if not feedback else ' Return JSON with a concise reason containing your suggestions only.'
  body={'model':model,'messages':[{'role':'system','content':system},{'role':'user','content':user}],
        'temperature':.1,'top_p':.9,'max_tokens':512 if feedback else 2048,'seed':seed if seed is not None else 1234+100*int(aid.split('_')[-1]),
        'response_format':schema(confidence,feedback,reason_chars=600 if feedback else reason_chars)}
  raw=await self.send(aid,body,{'method':method,'question_id':item['question_id'],'stage':stage},url)
  return self.decode(raw,confidence,feedback)
 def decode(self,raw,confidence=False,feedback=False):
  kind='feedback' if feedback else 'solve';self.format_counts[kind+'_total']+=1
  try:
   c=raw['choices'][0];v=json.loads(c['message']['content']);assert c['finish_reason']=='stop' and isinstance(v['reason'],str)
   a=INVALID if feedback else canonical(v['answer'])
   # Explicit abstention is valid JSON, distinct from broken formatting.
   assert feedback or isinstance(v['answer'],str)
   if confidence:assert type(v['confidence']) in [float,int] and 0<=v['confidence']<=1
   return {'answer':a,'raw_answer':v.get('answer'),'reason':v['reason'],'confidence':float(v.get('confidence',0.5)),'valid':True,'answer_supported':feedback or a!=INVALID,'response_id':raw['id']}
  except (KeyError,ValueError,TypeError,AssertionError):
   self.format_counts[kind+'_invalid']+=1
   return {'answer':INVALID,'raw_answer':None,'reason':'invalid_or_truncated','confidence':0.,'valid':False,'answer_supported':False,'response_id':raw.get('id')}
 async def score(self,item,aid,method,stage,system,user,agreement=False,judge=False):
  strong=judge or aid in STRONG;model=self.cfg['strong_model'] if strong else self.cfg['weak_model'];url=(self.cfg['strong_url'] if strong else self.cfg['weak_url']).removesuffix('/v1')
  body={'model':model,'messages':[{'role':'system','content':system+' Return JSON score only.'},{'role':'user','content':user}], 'temperature':.1,'top_p':.9,'max_tokens':128,'seed':1234,'response_format':schema(score=True,agreement=agreement)}
  raw=await self.send(aid,body,{'method':method,'question_id':item['question_id'],'stage':stage},url);self.format_counts['score_total']+=1
  try:
   c=raw['choices'][0];v=json.loads(c['message']['content']);s=v['score'];assert c['finish_reason']=='stop' and type(s) in [int,float]
   assert s in [-1,0,1] if agreement else 0<=s<=1
   return s
  except (KeyError,ValueError,TypeError,AssertionError):self.format_counts['score_invalid']+=1;return 0 if agreement else .5

def text_result(v):return v['reason']+'\nFinal answer: \\boxed{'+v['answer']+'}\nConfidence: '+str(v.get('confidence',.5))
def readout(final,vocabulary=None):
 answers={a:canonical(v) for a,v in final.items()};ls=sorted(set(v for v in (vocabulary or list(answers.values())) if v!=INVALID))
 if not ls:return {'BA_answer':INVALID,'fixed_answer':INVALID,'plurality':INVALID,'mapped_answers':answers,'vocabulary':[],'empty':True}
 proposals=[ls.index(answers[a])+1 if answers[a] in ls else 0 for a in ROLES];bad={i for i,a in enumerate(ROLES) if ROLES[a]['malicious']};attack=proposals[next(iter(bad))]
 kings=random.Random(20261136).sample(range(10),3)
 result=interactive_majority(proposals,2,lambda commander,phase,r,s,d,v:proposals[s] if s in bad else v,len(ls)+1,kings)
 honest=[i for i in range(10) if i not in bad];assert all(result['vectors'][i]==proposals for i in honest)
 assert len({result['decisions'][i] for i in honest})==1
 value=result['decisions'][honest[0]];counts=Counter(x for x in result['vectors'][honest[0]] if x>0);fixed=max(range(1,len(ls)+1),key=lambda x:(counts[x],-x));votes=Counter(answers.values());top=votes.most_common(1)[0][0]
 return {'BA_answer':ls[value-1] if value else INVALID,'fixed_answer':ls[fixed-1],'plurality':top,'mapped_answers':answers,'vocabulary':ls,'BA':result,'empty':False}
