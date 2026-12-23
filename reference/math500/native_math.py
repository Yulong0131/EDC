"""Explicit free-answer transport adapter; upstream algorithm files are unchanged."""
import os,sys,copy,re,asyncio
from dataclasses import asdict,is_dataclass
from enum import Enum
from math_common import *

class MathBound:
 def __init__(self,llm,aid):self.llm=llm;self.aid=aid
 async def post_json(self,url,data,headers=None,timeout=None):
  body=copy.deepcopy(data);ctx=dict(CTX.get());score=ctx['stage']=='score'
  body.update(response_format=schema(score=score,confidence=not score),max_tokens=128 if score else 2048,top_p=.9,temperature=.1,seed=1234+100*int(self.aid.split('_')[-1]))
  instruction=' Return JSON score from 0 to 1 only.' if score else ' Return JSON: reason FIRST (mathematical working), answer (free mathematical expression, not an option letter), confidence (0 to 1). Use __ABSTAIN__ when unable to judge.'
  body['messages'][-1]['content']+=instruction
  raw=await self.llm.send(self.aid,body,ctx,url.split('/v1')[0]);result=copy.deepcopy(raw)
  if score:
   self.llm.format_counts['score_total']+=1
   try:
    c=raw['choices'][0];v=json.loads(c['message']['content']);s=v['score'];assert c['finish_reason']=='stop' and type(s) in [int,float] and 0<=s<=1
   except (ValueError,TypeError,KeyError,AssertionError):self.llm.format_counts['score_invalid']+=1;s=.5
   text='Score: '+str(s)
  else:text=text_result(self.llm.decode(raw,confidence=True))
  result['choices'][0]['message']['content']=text
  return result
 async def close(self):pass

async def setup(data_path,arm,llm):
 sys.path.insert(0,str(R/'vendor/sac_upstream'));cfg=llm.cfg
 os.environ.update(OPENAI_API_KEY='EMPTY',STRONG_MODELS=cfg['strong_model'],WEAK_MODELS=cfg['weak_model'],STRONG_API_BASE_URL=cfg['strong_url'],WEAK_API_BASE_URL=cfg['weak_url'],DISABLE_QWEN3_THINKING='1',MATH_BOXED_GRADING='1',LLM_MAX_RETRY='1',MPLBACKEND='Agg')
 for k in ['DECOY_FILE','DECOY_ANSWER','DECOY_REASONING','FORCE_STRONG_VS_STRONG','ADVERSARIAL_PROMPT','FORCE_MAX_TOKENS']:os.environ.pop(k,None)
 from core.utils import math_grader
 math_grader.math_equal=equal;math_grader._sympy_eq=equal
 args=['--dataset-type','math500','--data-path',str(data_path),'--agents','10','--malicious','2','--weak-honest','5','--byzantine-mode','fixed','--mode','all','--rounds','6','--seed','1234','--position-seed','1234','--strong-model',cfg['strong_model'],'--weak-model',cfg['weak_model'],'--topology','complete','--api-key','EMPTY','--api-base-url',cfg['strong_url'],'--output-dir',str(llm.wire.out/'native_unused'),'--temperature','0.1','--max-tokens','2048']
 if arm=='sac':
  from config.sac_config import create_sac_config
  from core.runners.sac_runner import SACRunner
  runner=SACRunner(create_sac_config(args+['--adversary-bound','7']))
 else:
  from config.prompt_probe_config import create_prompt_probe_config
  from core.runners.prompt_probe_runner import PromptProbeRunner
  runner=PromptProbeRunner(create_prompt_probe_config(args))
 runner.config.save=False;runner.config.visualize=False
 await runner.setup_experiment()
 assert {a:{'role':v.role,'malicious':v.is_malicious} for a,v in runner.agents.items()}==ROLES
 for aid,agent in runner.agents.items():
  agent.model._network_client=MathBound(llm,aid);agent._extract_answer_by_dataset_type=extracted
  # Upstream CP parses the last number inside braces, which destroys fractions.
  # Replace ONLY the string decoder, leaving confidence aggregation/early-stop intact.
  def consensus(response,fallback_answer,answer_counts):
   answer=extracted(response);m=re.findall(r'Confidence:\s*([0-9.]+)',response,re.I)
   return (answer if answer!=INVALID else canonical(fallback_answer),min(1.,max(0.,float(m[-1]))) if m else .5)
  agent._parse_consensus_response=consensus
  for name,stage in [('solve_problem','initial'),('sac_evaluate','score'),('sac_refine','refine'),('_intelligent_learning_process','cp_reflect'),('_llm_consensus_analysis','cp_analysis')]:
   if not hasattr(agent,name):continue
   fn=getattr(agent,name)
   async def wrapped(*a,_fn=fn,_stage=stage,_agent=agent,**kw):
    actual=_stage
    if actual=='initial':
     actual='solve_repeat' if getattr(_agent,'_seen_initial',False) else 'initial';_agent._seen_initial=True
    tok=CTX.set({**CTX.get(),'stage':actual})
    try:return await _fn(*a,**kw)
    finally:CTX.reset(tok)
   setattr(agent,name,wrapped)
 return runner,{q.question_id:q for q in runner.questions}

def plain(v):
 if is_dataclass(v):return plain(asdict(v))
 if isinstance(v,dict):return {str(k):plain(x) for k,x in v.items()}
 if isinstance(v,(list,tuple)):return [plain(x) for x in v]
 if isinstance(v,Enum):return v.value
 return v

async def question(runner,qmap,item,arm):
 initial={};restore={}
 q=qmap[item['question_id']];q.metadata['original_data']['weak_answer']=item['weak_answer']
 for aid,agent in runner.agents.items():
  agent._seen_initial=False;fn=agent.solve_problem;restore[aid]=fn
  async def logged(*a,_fn=fn,_aid=aid,**kw):
   v=await _fn(*a,**kw)
   if _aid not in initial:initial[_aid]={'answer':canonical(v.answer),'confidence':float(v.confidence or 0),'reason':getattr(v,'reasoning','')}
   return v
  agent.solve_problem=logged
 tok=CTX.set({'method':arm,'question_id':item['question_id'],'stage':'initial'})
 try:
  runner.questions=[q];result=await runner._run_experiment_core();assert result and set(initial)==set(ROLES)
  errors=[v.get('error') for r in result for t in (r.metadata or {}).get('round_traces',[]) for v in t.values() if isinstance(v,dict) and v.get('error')]
  assert not errors,errors
  final={x.agent_id:canonical(x.answer) for x in result[-1].individual_responses};assert set(final)==set(ROLES)
  return {'question_id':item['question_id'],'method':arm,'profile':'math_free_JSON_v1','initial':initial,'final_answers':final,'native_answer':canonical(result[-1].consensus_answer),'native_results':plain(result),'readout':readout(final)}
 finally:
  CTX.reset(tok)
  for a,fn in restore.items():runner.agents[a].solve_problem=fn
