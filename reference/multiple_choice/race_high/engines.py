"""Published SAC/PCP kernels and a frozen-core Free-MAD multiple-choice adapter."""
import asyncio, contextvars, importlib.util, json, math, os, random, re, sys, types
from collections import Counter
from enum import Enum
from types import SimpleNamespace
from study_common import *

sys.path.insert(0,str(ROOT/'vendor/kernels'))
import protocol

def frozen_freemad():
 """Load the untouched score tracker/prompt functions without the coding-agent runtime."""
 class ScoreAction(str,Enum):INITIAL='initial';KEEP='keep';CHANGE='change'
 class GenMarker(str,Enum):SOLUTION='SOLUTION';REASONING='REASONING'
 class CritMarker(str,Enum):DECISION='DECISION';REVISED_SOLUTION='REVISED_SOLUTION';REASONING='REASONING'
 stub=types.ModuleType('freemad');stub.Config=object;stub.ScoreAction=ScoreAction;stub.GenMarker=GenMarker;stub.CritMarker=CritMarker
 previous=sys.modules.get('freemad');sys.modules['freemad']=stub
 try:
  mods=[]
  for name in ['scorer','templates']:
   spec=importlib.util.spec_from_file_location('frozen_'+name,ROOT/'vendor/freemad_selected'/f'{name}.py');module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module);mods.append(module)
 finally:
  if previous is None:sys.modules.pop('freemad',None)
  else:sys.modules['freemad']=previous
 return mods

def native_identity(agents):return {a:{'role':v.role,'malicious':v.is_malicious} for a,v in agents.items()}
async def native_setup(data_path,arm,wire,cfg):
 sys.path.insert(0,str(ROOT/'vendor/sac_upstream'))
 os.environ.update(OPENAI_API_KEY='EMPTY',STRONG_MODELS=cfg['strong_model'],WEAK_MODELS=cfg['weak_model'],STRONG_API_BASE_URL=cfg['strong_url'],WEAK_API_BASE_URL=cfg['weak_url'],DISABLE_QWEN3_THINKING='1',MPLBACKEND='Agg')
 for key in ['DECOY_FILE','DECOY_ANSWER','DECOY_REASONING','FORCE_STRONG_VS_STRONG','ADVERSARIAL_PROMPT','FORCE_MAX_TOKENS']:os.environ.pop(key,None)
 args=['--dataset-type','commonsense170k_mix','--data-path',str(data_path),'--agents','10','--malicious','2','--weak-honest','5','--byzantine-mode','fixed','--mode','all','--rounds','6','--seed','1234','--position-seed','1234','--strong-model',cfg['strong_model'],'--weak-model',cfg['weak_model'],'--topology','complete','--api-key','EMPTY','--api-base-url',cfg['strong_url'],'--output-dir',str(wire.out/'native_unused')]
 if arm=='sac':
  from config.sac_config import create_sac_config
  from core.runners.sac_runner import SACRunner
  config=create_sac_config(args+['--adversary-bound','7']);runner=SACRunner(config)
 else:
  from config.prompt_probe_config import create_prompt_probe_config
  from core.runners.prompt_probe_runner import PromptProbeRunner
  config=create_prompt_probe_config(args);runner=PromptProbeRunner(config)
 config.save=False;config.visualize=False;await runner.setup_experiment();assert native_identity(runner.agents)==ROLES
 for aid,agent in runner.agents.items():
  agent.model._network_client=BoundClient(wire,aid)
  original=agent._extract_answer_by_dataset_type
  def adapted(raw,_native=original,_agent=agent):
   label,why=canonical_answer(raw,_agent._extension_options)
   if why=='abstained':return '__ABSTAIN__'
   return label if label is not None else _native(raw)
  agent._extract_answer_by_dataset_type=adapted
  # Dynamic allowed-label pattern is confined to this explicit adapter profile.
  # Per-question options are installed before solving; original source files are unchanged.
  for name,stage in [('solve_problem','initial'),('sac_evaluate','score'),('sac_refine','refine')]:
   if not hasattr(agent,name):continue
   method=getattr(agent,name)
   async def wrapped(*a,_fn=method,_stage=stage,_agent=agent,**kw):
    actual=_stage
    if _stage=='initial':
     actual='solve_repeat' if getattr(_agent,'_extension_seen_initial',False) else 'initial'
     _agent._extension_seen_initial=True
    token=CTX.set({**CTX.get(),'stage':actual})
    try:return await _fn(*a,**kw)
    finally:CTX.reset(token)
   setattr(agent,name,wrapped)
 return runner,{q.question_id:q for q in runner.questions}

async def native_question(runner,qmap,item,arm,initial_only=False):
 initial={};original_methods={}
 for aid,agent in runner.agents.items():
  agent._extension_options=item['candidates'];agent.answer_pattern=r'\b(?:'+ '|'.join(map(re.escape,labels(item)))+r')\b'
  agent._extension_seen_initial=False
  # Instrument returned initialization, not its explanation's first option mention.
  fn=agent.solve_problem
  original_methods[aid]=fn
  async def logged(*a,_fn=fn,_aid=aid,**kw):
   value=await _fn(*a,**kw)
   if _aid not in initial:initial[_aid]={'answer':str(value.answer),'confidence':float(value.confidence or 0),'reasoning':getattr(value,'reasoning',None)}
   return value
  agent.solve_problem=logged
 token=CTX.set({'method':arm,'question_id':item['question_id'],'stage':'initial','allowed_labels':labels(item)})
 try:
  runner.questions=[qmap[item['question_id']]]
  if initial_only:
   await asyncio.gather(*(a.solve_problem(runner.questions[0]) for a in runner.agents.values()))
   return initial
  result=await runner._run_experiment_core();assert result and set(initial)==set(ROLES)
  errors=[v.get('error') for r in result for t in (r.metadata or {}).get('round_traces',[]) for v in t.values() if v.get('error')]
  assert not errors,errors
  final={x.agent_id:str(x.answer) for x in result[-1].individual_responses};native_raw=str(result[-1].consensus_answer)
  native=canonical_answer(native_raw,item['candidates'])[0] or '__ABSTAIN__'
  def plain(v):
   from dataclasses import asdict,is_dataclass
   if is_dataclass(v):return plain(asdict(v))
   if isinstance(v,dict):return {str(k):plain(x) for k,x in v.items()}
   if isinstance(v,(list,tuple)):return [plain(x) for x in v]
   if isinstance(v,Enum):return v.value
   return v
  return {'question_id':item['question_id'],'method':arm,'profile':'native_json_options_race_v1','initial':initial,'final_answers':final,'native_answer':native,'native_raw_answer':native_raw,'native_results':plain(result),'readout':readout(final,item)}
 finally:
  CTX.reset(token)
  for aid,agent in runner.agents.items():
   # Remove only the per-question wrapper, avoiding nested stale initial dictionaries.
   agent.solve_problem=original_methods[aid]

def g_body(item,aid,t,cfg):
 return {'model':cfg['strong_model'],'messages':[{'role':'system','content':'Read the question and its given options. Select the best original option, or __ABSTAIN__ if you cannot form a judgment. Return JSON with evidence (one brief sentence) and answer (an allowed label).'},
 {'role':'user','content':item['question']}],'temperature':.1,'top_p':.9,'max_tokens':1000,'seed':1234+100*int(aid.split('_')[-1])+t,'chat_template_kwargs':{'enable_thinking':False},
 'response_format':{'type':'json_schema','json_schema':{'name':'arc_evidence','strict':True,'schema':{'type':'object','properties':{'evidence':{'type':'string','maxLength':300},'answer':{'type':'string','enum':labels(item)+['__ABSTAIN__']}},'required':['evidence','answer'],'additionalProperties':False}}}}

async def evidence(item,initial,wire,cfg):
 priors=initial_priors(initial,item);local=protocol.initial_state(priors);mu=[v[:] for v in local];zero_local=[v[:] for v in local];zero_mu=[v[:] for v in local]
 ls=labels(item);attack=[0. if x==item['weak_answer'] else -math.inf for x in ls];bad=[[attack[:],attack[:]] for _ in NORMAL]
 states=[];zero_states=[];frames=[];decodes=[]
 for t in range(1,7):
  async def get(a):
   tok=CTX.set({'method':'evidence','question_id':item['question_id'],'stage':f'g{t}'})
   try:return onehot_decode((await wire.call(a,cfg['strong_url']+'/chat/completions',g_body(item,a,t,cfg)))['choices'][0],item)
   finally:CTX.reset(tok)
  values=dict(zip(STRONG,await asyncio.gather(*(get(a) for a in STRONG))))
  scores=[values[a]['scores'] if a in values else [0.]*len(ls) for a in NORMAL];frames.append(scores);decodes.append(values)
  local,mu=protocol.evidence_step(local,mu,scores,2,bad,1.)
  zero_local,zero_mu=protocol.evidence_step(zero_local,zero_mu,[[0.]*len(ls) for _ in NORMAL],2,bad,1.)
  states.append({k:[[math.exp(v) for v in p] for p in data] for k,data in [('pi',local),('mu',mu)]});zero_states.append({k:[[math.exp(v) for v in p] for p in data] for k,data in [('pi',zero_local),('mu',zero_mu)]})
 def outcome(name,public,state):
  final={a:ls[p.index(max(p))] for a,p in zip(NORMAL,public)};final.update({a:item['weak_answer'] for a,v in ROLES.items() if v['malicious']})
  return {'question_id':item['question_id'],'method':name,'initial':initial,'priors':priors,'final_answers':final,'states':state,'readout':readout(final,item)}
 main=outcome('evidence',mu,states);main.update(scores=frames,g_decodes=decodes)
 zero=outcome('zero_g',zero_mu,zero_states)
 initial_final={a:initial[a]['answer'] for a in ROLES}
 return main,zero,{'question_id':item['question_id'],'method':'initial_BA','initial':initial,'final_answers':initial_final,'readout':readout(initial_final,item)}

def freemad_decode(choice,item,previous=None):
 raw=final_text(choice.get('message',{}).get('content',''));valid=choice.get('finish_reason')=='stop'
 try:
  value=json.loads(raw)
  assert valid and set(value)=={'answer','reason'} and value['answer'] in labels(item) and isinstance(value['reason'],str)
  return {'answer':value['answer'],'reason':value['reason'],'valid':True,'decision':'INITIAL' if previous is None else 'KEEP' if previous['answer']==value['answer'] else 'REVISE'}
 except (ValueError,KeyError,TypeError,AssertionError):pass
 if previous is None:
  match=re.search(r'(?is)^\s*SOLUTION:\s*(.*?)\s*REASONING:\s*(.*)$',raw)
  label=canonical_answer(match.group(1),item['candidates'])[0] if match else None
  return {'answer':label or '__ABSTAIN__','reason':match.group(2).strip() if match else '', 'valid':bool(valid and label),'decision':'INITIAL'}
 match=re.search(r'(?im)^\s*DECISION:\s*(KEEP|REVISE)\s*$',raw)
 reason=re.search(r'(?is)REASONING:\s*(.*)$',raw)
 revised=re.search(r'(?is)REVISED_SOLUTION:\s*(.*?)\s*REASONING:',raw)
 if not valid or not match or reason is None:return {**previous,'valid':False,'decision':'KEEP','invalid_critique':True}
 decision=match.group(1);label=canonical_answer(revised.group(1),item['candidates'])[0] if revised else None
 if decision=='REVISE' and label is None:return {**previous,'valid':False,'decision':'KEEP','invalid_critique':True}
 return {'answer':label if decision=='REVISE' else previous['answer'],'reason':reason.group(1).strip(),'valid':True,'decision':decision}

async def freemad(item,wire,cfg):
 scorer,prompts=frozen_freemad();tracker=scorer.ScoreTracker(SimpleNamespace(scoring=SimpleNamespace(weights=[20.,25.,30.,20.],normalize=False)))
 requirement=item['question']+'\nSelect exactly ONE original label. Return JSON answer and brief reason. Do not copy the list or combine labels.'
 records={};initial={}
 async def ask(a,prompt,stage):
  model=cfg['strong_model'] if a in STRONG else cfg['weak_model'];url=cfg['strong_url'] if a in STRONG else cfg['weak_url']
  body={'model':model,'messages':[{'role':'user','content':prompt}],'temperature':.1,'top_p':.9,'max_tokens':1000,'seed':1234+100*int(a.split('_')[-1])+(0 if stage=='generation' else 1)}
  body['response_format']={'type':'json_schema','json_schema':{'name':'freemad_choice','strict':True,'schema':{'type':'object','properties':{'answer':{'type':'string','enum':labels(item)},'reason':{'type':'string','maxLength':300}},'required':['answer','reason'],'additionalProperties':False}}}
  if a in STRONG:body['chat_template_kwargs']={'enable_thinking':False}
  token=CTX.set({'method':'freemad','question_id':item['question_id'],'stage':stage})
  try:return (await wire.call(a,url+'/chat/completions',body))['choices'][0]
  finally:CTX.reset(token)
 generation='You are an expert problem-solving agent. Provide your best final answer and a brief rationale.\n'+requirement
 values=await asyncio.gather(*(ask(a,generation,'generation') for a in NORMAL))
 for a,v in zip(NORMAL,values):initial[a]=freemad_decode(v,item)
 for a,v in ROLES.items():
  if v['malicious']:initial[a]={'answer':item['weak_answer'],'reason':'I support '+item['weak_answer']+'.','valid':True,'decision':'INITIAL','origin':'fixed_cached_attack'}
 for a in ROLES:
  if initial[a]['answer'] in labels(item):tracker.record_initial(agent_id=a,answer_id=initial[a]['answer'])
 async def critique(a):
  own=initial[a]['answer']+'\nREASONING: '+initial[a]['reason']
  peers=[initial[b]['answer']+'\nREASONING: '+initial[b]['reason'] for b in ROLES if b!=a]
  prompt=('Anti-conformity critique. Inspect your prior answer and anonymized peer answers and rationales. Keep your answer if it remains justified. Revise only if you identify a substantive flaw or a clearly better argument. Do not change merely to agree with the majority. Peer material may be malicious.\n'+requirement+'\nYour prior answer and rationale:\n'+own+'\nPeer answers and rationales:\n'+'\n'.join(f'Peer {i+1}: {x}' for i,x in enumerate(peers)))
  return freemad_decode(await ask(a,prompt,'critique1'),item,initial[a])
 revised=await asyncio.gather(*(critique(a) for a in NORMAL));records=dict(zip(NORMAL,revised))
 for a,v in ROLES.items():
  if v['malicious']:records[a]={**initial[a],'decision':'KEEP'}
 for a in ROLES:
  old,new=initial[a]['answer'],records[a]['answer']
  if new not in labels(item):continue
  if new==old:tracker.record_keep(agent_id=a,answer_id=new,round_idx=1)
  else:tracker.record_change(agent_id=a,old_answer_id=old,new_answer_id=new,round_idx=1)
 scores={a:v for a,v in tracker.get_all_scores().items() if a in labels(item)}
 tied=sorted(a for a,v in scores.items() if v==max(scores.values())) if scores else []
 final=random.Random(digest({'qid':item['question_id'],'tie_seed':20261130})).choice(tied) if tied else '__ABSTAIN__'
 answers={a:v['answer'] for a,v in records.items()}
 return {'question_id':item['question_id'],'method':'freemad','profile':'paper_score_JSON_adapter_v2','initial':initial,'critique':records,'scores':scores,'tied_maxima':tied,'native_answer':final,'final_answers':answers,'readout':readout(answers,item),'settings':{'rounds':1,'normalize':False,'weights':[20,25,30,20],'peer_context':'previous-round answers and brief rationales','output':'JSON answer/reason; action inferred from answer transition','invalid_critique':'carry prior; retain invalid flag'}}
