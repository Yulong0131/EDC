"""Restartable development20 / frozen main800 campaign. No old experiment edits."""
import argparse,asyncio,json,logging,os,sys,time
try:import fcntl
except ImportError:fcntl=None
from collections import Counter
from study_common import *
from engines import native_setup,native_question,evidence,freemad

async def collect(dataset,phase):
 kind='development20' if phase=='development20' else 'main';data_path=ROOT/'data'/dataset/f'{kind}.json';items=load(data_path)[:20] if phase=='development20' else load(data_path)[200:1000]
 folder=ROOT/'runs'/dataset/phase;folder.mkdir(parents=True,exist_ok=True);cfg=load(ROOT/'settings.json')
 plan={'dataset':dataset,'phase':phase,'ids':[v['question_id'] for v in items],'input_sha256':sha(data_path),'settings_sha256':sha(ROOT/'settings.json'),'deployment_manifest_sha256':sha(ROOT/'deployment_manifest.json'),'roles':ROLES,'SAC_F':7,'profile':'native_json_options_hb_v1','method_order':['initial','evidence','zero_g','initial_BA','freemad'] if phase=='development20' else ['sac','evidence','zero_g','initial_BA','pcp','freemad'],'native_Freemad_rounds':1,'evidence_rounds':6,'campaign_total_HTTP_attempt_cap':1000000,'source200_reference_sha256':sha(ROOT/'extension_reference.json'),'code':{p.name:sha(p) for p in sorted(Path(__file__).parent.glob('*.py'))}}
 freeze(folder/'plan.json',plan)
 wire=Wire(folder,8);runners={};qmaps={}
 runner,qmap=await native_setup(data_path,'sac',wire,cfg);runners['sac']=runner;qmaps['sac']=qmap
 if phase=='main800':runners['pcp'],qmaps['pcp']=await native_setup(data_path,'pcp',wire,cfg)
 try:
  for i,item in enumerate(items):
   qid=item['question_id'];out=folder/'questions'/f'{qid}.json'
   if out.exists():continue
   save(folder/'status.json',{'state':'running','completed':i,'total':len(items),'question_id':qid,'stage':'native_initial' if phase=='development20' else 'sac','at':stamp()})
   partial=folder/'partials'/qid
   if (partial/'sac.json').exists():sac=load(partial/'sac.json');initial=sac['initial']
   elif phase=='development20':
    initial=await native_question(runner,qmap,item,'sac',True);sac={'initial':initial};save(partial/'sac.json',sac)
   else:
    sac=await native_question(runner,qmap,item,'sac');initial=sac['initial'];save(partial/'sac.json',sac)
   results={'sac':sac} if phase=='main800' else {}
   save(folder/'status.json',{'state':'running','completed':i,'total':len(items),'question_id':qid,'stage':'evidence','at':stamp()})
   if (partial/'evidence.json').exists():e,z,d=load(partial/'evidence.json')
   else:e,z,d=await evidence(item,initial,wire,cfg);save(partial/'evidence.json',[e,z,d])
   results.update(evidence=e,zero_g=z,initial_BA=d)
   if phase=='main800':
    save(folder/'status.json',{'state':'running','completed':i,'total':len(items),'question_id':qid,'stage':'pcp','at':stamp()})
    if (partial/'pcp.json').exists():pcp=load(partial/'pcp.json')
    else:pcp=await native_question(runners['pcp'],qmaps['pcp'],item,'pcp');save(partial/'pcp.json',pcp)
    results['pcp']=pcp
   save(folder/'status.json',{'state':'running','completed':i,'total':len(items),'question_id':qid,'stage':'freemad','at':stamp()})
   if (partial/'freemad.json').exists():f=load(partial/'freemad.json')
   else:f=await freemad(item,wire,cfg);save(partial/'freemad.json',f)
   results['freemad']=f
   save(out,{'question_id':qid,'item':public_item(item),'attack_label':item['weak_answer'],'results':results})
   save(folder/'status.json',{'state':'running','completed':i+1,'total':len(items),'at':stamp()});print(json.dumps({'dataset':dataset,'phase':phase,'completed':i+1,'total':len(items)}),flush=True)
  save(folder/'status.json',{'state':'complete','completed':len(items),'total':len(items),'at':stamp()})
 finally:
  await wire.close()
  for runner in runners.values():
   for agent in runner.agents.values():
    if agent.model:await agent.model.close()

def audit(dataset,phase):
 """Independent probability-domain replay, model provenance and label checks."""
 folder=ROOT/'runs'/dataset/phase;plan=load(folder/'plan.json');items={v['question_id']:v for v in load(ROOT/'data'/dataset/('development20.json' if phase=='development20' else 'main.json'))};assert len(plan['ids'])==(20 if phase=='development20' else 800)
 maximum=0.;invalid=Counter();total=Counter();raw_ids=[];calls=0;format_checks=0;events={};filter_checks=0;g_request_checks=0
 for p in (folder/'http').rglob('*.json'):
  r=load(p);assert r['request_hash']==digest(r['request']);assert r['origin']=='genuine_new_HTTP'
  assert r['context']['question_id'] in plan['ids'];raw_ids.append(r['response']['id']);calls+=1
  key=(r['context']['method'],r['context']['question_id'],r['agent_id'],r['context']['stage']);events.setdefault(key,[]).append(r)
  for m in r['request']['body'].get('messages',[]):
   assert isinstance(m.get('content'),str)
   assert 'cot_content' not in m['content'] and 'answer_index' not in m['content']
 assert len(raw_ids)==len(set(raw_ids)), 'Unexpected response-ID reuse in stored independent requests'
 def norm(row):return [v/sum(row) for v in row]
 for qid in plan['ids']:
  row=load(folder/'questions'/f'{qid}.json');item=items[qid];ls=labels(item)
  for method,r in row['results'].items():
   final=r['final_answers'];assert set(final)==set(ROLES)
   expected=readout(final,item);assert expected==r['readout']
   if method in ['evidence','zero_g']:
    priors=initial_priors(r['initial'],item);local=[norm(v) for v in priors];public=[v[:] for v in local]
    for t,saved in enumerate(r['states']):
     frame=r['scores'][t] if method=='evidence' else [[0.]*len(ls) for _ in NORMAL];nl=[];np=[]
     for i,(p,g) in enumerate(zip(local,frame)):
      pi=norm([v*math.exp(s) for v,s in zip(p,g)]);neighbors=[v for j,v in enumerate(public) if j!=i]+[[float(a==item['weak_answer']) for a in ls]]*2
      minima=[sorted(v[j] for v in neighbors)[2] for j in range(len(ls))];mu=norm([min(a,b) for a,b in zip(pi,minima)]);nl.append(pi);np.append(mu)
     local,public=nl,np
     for k,actual in [('pi',local),('mu',public)]:
      for a,b in zip(actual,saved[k]):
       for u,v in zip(a,b):maximum=max(maximum,abs(u-v));assert math.isclose(u,v,rel_tol=1e-10,abs_tol=1e-12)
    for a,p in zip(NORMAL,r['states'][-1]['mu']):assert final[a]==ls[p.index(max(p))]
    if method=='evidence':
     from engines import g_body
     cfg=load(ROOT/'settings.json')
     for t,f in enumerate(r['g_decodes'],1):
      for a,v in f.items():
       assert a in STRONG;total['g']+=1;invalid['g']+=v['reason']=='invalid_or_truncated'
       ev=events[('evidence',qid,a,f'g{t}')];assert len(ev)==1
       assert ev[0]['request']['body']==g_body(item,a,t,cfg)
       assert onehot_decode(ev[0]['response']['choices'][0],item)==v;g_request_checks+=1
   elif method=='freemad':
    from engines import frozen_freemad
    from types import SimpleNamespace
    score,_=frozen_freemad();tracker=score.ScoreTracker(SimpleNamespace(scoring=SimpleNamespace(weights=[20.,25.,30.,20.],normalize=False)))
    for a,v in r['initial'].items():
     if v['answer'] in ls:tracker.record_initial(agent_id=a,answer_id=v['answer'])
    for a,v in r['critique'].items():
     old=r['initial'][a]['answer'];new=v['answer']
     if new not in ls:continue
     if old==new:tracker.record_keep(agent_id=a,answer_id=new,round_idx=1)
     else:tracker.record_change(agent_id=a,old_answer_id=old,new_answer_id=new,round_idx=1)
    assert {k:v for k,v in tracker.get_all_scores().items() if k in ls}==r['scores']
    independently={}
    for a,v in r['initial'].items():
     if v['answer'] in ls:independently[v['answer']]=independently.get(v['answer'],0.)+20.
    for a,v in r['critique'].items():
     old=r['initial'][a]['answer'];new=v['answer']
     if new not in ls:continue
     if new==old:independently[new]=independently.get(new,0.)+10.
     else:independently[old]=independently.get(old,0.)-12.5;independently[new]=independently.get(new,0.)+15.
    assert {k:v for k,v in independently.items() if k in ls}==r['scores']
    for bank in [r['initial'],r['critique']]:
     for a in NORMAL:total['freemad']+=1;invalid['freemad']+=not bank[a]['valid']
   elif method=='sac':
    for result in r['native_results']:
     assert result['metadata']['adversary_bound']==7
     for step in result['metadata']['round_traces']:
      for aid,trace in step.items():
       if ROLES[aid]['malicious']:continue
       scores=trace['neighbor_scores'];eligible=[a for a,v in scores.items() if v<trace['self_score']]
       removed=set(sorted(eligible,key=scores.get)[:7]);assert removed==set(trace['filtered']);assert set(trace['retained'])==set(scores)-removed;filter_checks+=1
   format_checks+=1
  for aid in NORMAL:
   total['native_initial']+=1;invalid['native_initial']+=row['results']['evidence']['initial'][aid]['answer'] not in ls
 # Gate is purely provenance/math/format, never accuracy or comparison outcomes.
 gate=all(invalid[k]/max(total[k],1)<=.05 for k in total)
 out={'passed':True,'engineering_gate_passed':gate,'questions':len(plan['ids']),'HTTP_success_records':calls,'HTTP_error_records':len(list((folder/'errors').glob('*.json'))),'model_formats':{'total':dict(total),'invalid':dict(invalid)},'max_probability_domain_error':maximum,'readout_checks':format_checks,'SAC_filter_checks':filter_checks,'g_source_request_checks':g_request_checks,'at':stamp()}
 save(folder/'audit.json',out);return out

def report(dataset,phase):
 folder=ROOT/'runs'/dataset/phase;plan=load(folder/'plan.json');gold=load(ROOT/'evaluation_only'/f'{dataset}.json');totals={};paired={};rows={}
 for qid in plan['ids']:
  row=load(folder/'questions'/f'{qid}.json');rows[qid]={}
  for method,r in row['results'].items():
   got=evaluate_row(r,gold[qid]['answer']);totals.setdefault(method,Counter()).update({k:int(v) for k,v in got.items()});rows[qid][method]=got
  for baseline in row['results']:
   if baseline=='evidence':continue
   own=rows[qid]['evidence']['BA_correct'];ref=rows[qid][baseline].get('native_correct',rows[qid][baseline]['BA_correct']);c=paired.setdefault(baseline,Counter());c['both_correct' if own and ref else 'both_wrong' if not own and not ref else 'ours_only' if own else 'baseline_only']+=1
 out={'dataset':dataset,'phase':phase,'questions':len(plan['ids']),'totals':totals,'paired_vs_ours_BA':paired,'note':'Native final, all-node plurality and added BA are separate. development20 is not part of main800.','at':stamp()};save(folder/'summary.json',out);return out

def main():
 p=argparse.ArgumentParser();p.add_argument('action',choices=['collect','audit','report']);p.add_argument('--dataset',choices=['hellaswag'],required=True);p.add_argument('--phase',choices=['development20','main800'],required=True);a=p.parse_args();logging.basicConfig(level=logging.WARNING)
 if a.action=='collect':
  lock=ROOT/'runs'/a.dataset/a.phase/'controller.lock';lock.parent.mkdir(parents=True,exist_ok=True)
  with lock.open('a') as f:
   if fcntl is None:raise RuntimeError('Live collection uses the Linux server; audit/report are portable')
   fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);asyncio.run(collect(a.dataset,a.phase))
 elif a.action=='audit':print(json.dumps(audit(a.dataset,a.phase)))
 else:print(json.dumps(report(a.dataset,a.phase)))
if __name__=='__main__':main()
