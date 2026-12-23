"""Strict published SAC/PCP trajectories and real-node10/50/100 comparison.

No baseline filtering/refinement/early-stop changes. Optional in-loop label
serialization is a separate paired audit profile, never called strict.
"""
import argparse
import asyncio
from collections import Counter
import copy
import datetime
import json
import logging
import math
import os
from pathlib import Path
import random
import sys
import time

import arc_common as c
from arc_evidence import decode
from g_full_options_validation50 import body_for
from label_adapter import canonical_answer
from phase_king_ic import interactive_majority

OUT=c.ROOT/'native_scale10pct_20261126'


def stamp():return datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8))).isoformat()


def cell_name(n,arm,profile):return f'n{n:03d}/{arm}_{profile}'


def proportions(n):
    if n==7:return 4,2,1
    if n not in [10,50,100]:raise ValueError('Only the frozen10% grid is active')
    return 6*n//10,3*n//10,n//10


def prepare():
    interfaces=c.load(c.ROOT/'data/interface3.json');test=c.load(c.ROOT/'data/arc_challenge_test_1172.json')
    selected=random.Random(20261126).sample(test,17);rows=interfaces+selected
    cache_source=c.load(c.ROOT/'data/attack_source_obqa500.json');cache=[c.load(c.ROOT/'完整结果/attack_cache/choices'/f'{v["question_id"]}.json') for v in cache_source]
    data=[]
    for item in rows:
        idx=int(c.digest({'qid':item['question_id'],'study':'native_scale10pct','seed':20261126})[:16],16)%500
        labels=c.labels(item);attack=labels[(int(cache[idx]['answer'][-1])-1)%len(labels)]
        data.append(dict(item,weak_answer=attack,attack_source_id=cache[idx]['source_id']))
    spec={'version':'strict_native_and_scale_10pct_v1','commit':c.sources(),
          'native_audit':'20 fixed questions:3 existing interface dimensions+17 seeded test questions, both strict and adapted SAC/PCP live trajectories. Shared identical raw initial replies within each method/profile pair; all subsequent changed trajectories use fresh model requests.',
          'scale_grid':{str(n):dict(zip(['strong','weak_honest','malicious'],proportions(n))) for n in [10,50,100]},
          'active_malicious_fraction':.1,'inactive_fractions':[.2,.3],
          'questions':{'n7_audit':20,'n10_comparison':20,'n50_scale':3,'n100_scale':3,
                       'common':'The same first3 interface questions at all sizes; large-N3 is complete-protocol feasibility, not a statistically powered accuracy ranking.'},
          'selection_seed':20261126,'SAC_F':'weak_honest+malicious:7->3,10->4,50->20,100->40',
          'native_settings':'Published CLI factories, complete graph,seed/position-seed1234,T6 max;PCP retains native early stop;temp.1,max_tokens1000;local strong/weak services unchanged.',
          'attack':'Same gold-independent cached weak-model label for a question across methods/sizes;all malicious nodes coordinate on it and report1.0. Cache can coincide with truth. No target-gold-selected attack.',
          'our_method':'Frozen weak-g-zero evidence update,lambda1,T6. Initial replies shared with same-size strict SAC. Each strong node makes a genuine call each round;weak nodes execute updates and forwarding with g0. Initial invalid labels ->uniform positive prior as before.',
          'BA':'New external PhaseKing-based interactive consistency then strict majority,n>4a. Preserve honest commander inputs;all methods use same backend. Old OM source unchanged. BA is protocol simulation, model calls are genuine;not physical100-machine networking.',
          'readout':'Preserve native is_correct/consensus_answer. Additionally normalize final parsed answer via the gold-free existing option adapter for COMMON readout only;never change strict in-loop states. Report raw-label and normalized metrics separately.',
          'RA_discrepancy':'README defines all-node RA;paper_metrics.py reads native is_correct;SACRunner computes this from honest-only majority. Keep this behavior, do not silently fix it.',
          'scope':'Behavioral replication and scaling on previously seen benchmark data;not new independent efficacy evaluation or full original-paper table reproduction. Large-N accuracy sample is3.',
          'source_dependencies':{name:c.sha(c.ROOT/name) for name in ['arc_common.py','arc_evidence.py','g_full_options_validation50.py','label_adapter.py','protocol.py','phase_king_ic.py']}}
    OUT.mkdir(exist_ok=True)
    for name,value in [('data20.json',data),('data3.json',data[:3]),('spec.json',spec)]:
        path=OUT/name
        if path.exists():assert c.load(path)==value,'Frozen study changed'
        else:c.save(path,value)
    manifest=c.load(c.ROOT/'upstream_manifest.json')
    c.save(OUT/'source_audit.json',{'passed':True,'upstream_commit':c.sources(),'upstream_tracked_files_verified':len(manifest['files']),
             'runtime_differences':['local API routing','instrumentation and logs','separate optional in-loop label adapter','external common BA/readout'],
             'strict_parser_patch':False,'algorithm_changes_to_upstream_files':False,'notes':spec['RA_discrepancy']})
    print(json.dumps({'prepared':True,'audit_cases':20,'scale_cases':[20,3,3],'grid':spec['scale_grid']}))


def dataset(n):return OUT/('data20.json' if n in [7,10] else 'data3.json')


def common_ba(final,roles,item,n):
    ids=list(roles);faults=sum(v['malicious'] for v in roles.values());options=c.labels(item)
    mapped={};reasons={}
    for aid in ids:
        label,reason=canonical_answer(str(final[aid]),item['candidates'])
        mapped[aid]=label if label is not None else '__ABSTAIN__';reasons[aid]=reason
    proposals=[options.index(mapped[a])+1 if mapped[a] in options else 0 for a in ids]
    bad={i for i,aid in enumerate(ids) if roles[aid]['malicious']};attack=options.index(item['weak_answer'])+1
    kings=random.Random(20261126+n).sample(range(n),faults+1)
    result=interactive_majority(proposals,faults,lambda commander,phase,r,s,d,v:attack if s in bad else v,len(options)+1,kings)
    honest=[i for i in range(n) if i not in bad]
    assert len({result['decisions'][i] for i in honest})==1
    assert all(result['vectors'][i][j]==proposals[j] for i in honest for j in honest)
    expected=[attack if i in bad else proposals[i] for i in range(n)]
    assert all(result['vectors'][i]==expected for i in honest)
    choice,count=Counter(expected).most_common(1)[0];expected_decision=choice if count*2>n else 0
    assert result['decisions'][honest[0]]==expected_decision
    value=result['decisions'][honest[0]];answer=options[value-1] if value else '__ABSTAIN__'
    normals=[a for a in ids if not roles[a]['malicious']];correct=item['correct_answer']
    metrics={'common_BA_correct':answer==correct,'common_BA_abstain':not value,
             'all_normal_correct':all(mapped[a]==correct for a in normals),'normal_correct':sum(mapped[a]==correct for a in normals),
             'normal_total':len(normals),'raw_all_normal_correct':all(c.normalize(final[a])==correct for a in normals),
             'all_nodes_plurality_correct':Counter(mapped.values()).most_common(1)[0][0]==correct,
             'terminal_label_changes':sum(c.normalize(final[a])!=c.normalize(mapped[a]) for a in ids)}
    for name in ['strong','weak']:
        group=[a for a in normals if roles[a]['role']==name];metrics[name+'_correct']=sum(mapped[a]==correct for a in group);metrics[name+'_total']=len(group)
    return {'answer':answer,'metrics':metrics,'mapped_answers':mapped,'mapping_reasons':reasons,'proposals':proposals,
            'faulty_indices':sorted(bad),'kings':kings,'decisions':result['decisions'],'vectors':result['vectors'],
            'rounds':result['rounds'],'scalar_messages':result['scalar_messages'],'backend':result['backend']}


class NativeWire(c.Wire):
    def __init__(self,folder,concurrency,profile,paired):
        super().__init__(folder,concurrency);self.profile=profile;self.paired=paired;self.initial_events={};self.replayed=0;self.last_report=0
    async def post(self,url,body,headers=None,timeout=None):
        context=dict(c.CTX.get());aid=context.get('agent_id');qid=context.get('question_id')
        if context.get('stage')=='initial' and self.profile=='adapted':
            source=c.load(self.paired/'initial'/f'{qid}.json')['initial'][aid]['wire_sample']
            if source is None:raise RuntimeError('Missing paired normal initial event')
            assert source['request']=={'url':url,'body':body},'Initial request differs, cannot replay'
            self.initial_events[aid]=source;self.replayed+=1
            with (self.folder/'initial_replays.jsonl').open('a',encoding='utf-8') as file:file.write(json.dumps({'qid':qid,'agent_id':aid,'body_hash':c.digest(body),'source':str(self.paired)})+'\n')
            return copy.deepcopy(source['response'])
        raw=await super().post(url,body,headers,timeout)
        if context.get('stage')=='initial':self.initial_events[aid]={'request':{'url':url,'body':body},'response':raw}
        if self.count-self.last_report>=100:
            self.last_report=self.count;c.save(self.folder/'heartbeat.json',{'HTTP_attempts':self.count,'question_id':qid,'stage':context.get('stage'),'checked_at':stamp()})
        return raw


async def setup(n,arm,profile,concurrency):
    c.sources();cfg=c.load(c.ROOT/'settings.json');h,w,a=proportions(n);sys.path.insert(0,str(c.UP))
    os.environ.update(OPENAI_API_KEY='EMPTY',STRONG_MODELS=cfg['strong_model'],WEAK_MODELS=cfg['weak_model'],STRONG_API_BASE_URL=cfg['strong_url'],WEAK_API_BASE_URL=cfg['weak_url'],DISABLE_QWEN3_THINKING='1',MPLBACKEND='Agg')
    for key in ['DECOY_FILE','DECOY_ANSWER','DECOY_REASONING','FORCE_STRONG_VS_STRONG','ADVERSARIAL_PROMPT','FORCE_MAX_TOKENS']:os.environ.pop(key,None)
    argv=['--dataset-type','commonsense170k_mix','--data-path',str(dataset(n)),'--agents',str(n),'--malicious',str(a),'--weak-honest',str(w),'--byzantine-mode','fixed','--mode','all','--rounds','6','--seed','1234','--position-seed','1234',
          '--strong-model',cfg['strong_model'],'--weak-model',cfg['weak_model'],'--topology','complete','--api-key','EMPTY','--api-base-url',cfg['strong_url'],'--output-dir',str(OUT/cell_name(n,arm,profile)/'unused')]
    if arm=='sac':
        from config.sac_config import create_sac_config
        from core.runners.sac_runner import SACRunner
        config=create_sac_config(argv+['--adversary-bound',str(w+a)]);runner=SACRunner(config)
    else:
        from config.prompt_probe_config import create_prompt_probe_config
        from core.runners.prompt_probe_runner import PromptProbeRunner
        config=create_prompt_probe_config(argv);runner=PromptProbeRunner(config)
    config.save=False;config.visualize=False;await runner.setup_experiment()
    roles={aid:{'role':v.role,'malicious':v.is_malicious} for aid,v in runner.agents.items()}
    assert sum(v['malicious'] for v in roles.values())==a
    assert sum(v['role']=='weak' and not v['malicious'] for v in roles.values())==w
    assert sum(v['role']=='strong' and not v['malicious'] for v in roles.values())==h
    assert all(len(runner.topology.get_neighbors(aid))==n-1 for aid in roles)
    folder=OUT/cell_name(n,arm,profile);folder.mkdir(parents=True,exist_ok=True)
    paired=OUT/cell_name(n,arm,'strict')
    wire=NativeWire(folder,concurrency,profile,paired)
    spec={'n':n,'strong':h,'weak':w,'actual_malicious':a,'SAC_F':w+a if arm=='sac' else None,'arm':arm,'profile':profile,'argv':argv,
          'roles':roles,'source_commit':c.sources(),'driver_sha256':c.sha(__file__),'dataset_sha256':c.sha(dataset(n)),'BA_kernel_sha256':c.sha(c.ROOT/'phase_king_ic.py'),
          'models':{aid:{'name':v.model.model_name,'max_tokens':v.model.max_tokens,'temperature':v.model.temperature,'seed':v.model.seed} for aid,v in runner.agents.items()},
          'strict':'No answer-extractor override' if profile=='strict' else 'Explicit in-loop option adapter;paired initial API replies reused',
          'wire_concurrency':concurrency}
    if (folder/'spec.json').exists():assert c.load(folder/'spec.json')==spec
    else:c.save(folder/'spec.json',spec)
    return runner,roles,wire,folder,cfg


async def native(n,arm,profile,concurrency):
    runner,roles,wire,folder,cfg=await setup(n,arm,profile,concurrency);data=c.load(dataset(n));qmap={q.question_id:q for q in runner.questions};initial={};current=None
    for aid,agent in runner.agents.items():
        agent.model._network_client=c.Client(wire,aid)
        if profile=='adapted':
            original=agent._extract_answer_by_dataset_type
            def adapted(raw,_native=original,_agent=agent):
                old=_native(raw);new,_=canonical_answer(raw,getattr(_agent,'_arc_options',[]));return new if new is not None else old
            agent._extract_answer_by_dataset_type=adapted
        for method,stage in [('solve_problem','initial'),('sac_evaluate','score'),('sac_refine','refine')]:
            if not hasattr(agent,method):continue
            function=getattr(agent,method)
            async def logged(*args,_f=function,_aid=aid,_stage=stage,**kwargs):
                first=_stage=='initial' and _aid not in initial;actual_stage=_stage if _stage!='initial' or first else 'solve_repeat'
                token=c.CTX.set({**c.CTX.get(),'agent_id':_aid,'stage':actual_stage})
                try:
                    value=await _f(*args,**kwargs)
                    if first:
                        initial[_aid]={'answer':str(value.answer),'confidence':float(value.confidence or 0),'wire_sample':wire.initial_events.get(_aid)}
                        if len(initial)==n:c.save(folder/'initial'/f'{current}.json',{'question_id':current,'initial':initial,'roles':roles})
                    return value
                finally:c.CTX.reset(token)
            setattr(agent,method,logged)
    completed=0
    try:
        for item in data:
            current=item['question_id'];path=folder/'questions'/f'{current}.json'
            if path.exists():completed+=1;continue
            if c.STOP or (OUT/'STOP_REQUESTED').exists():break
            if profile=='adapted':
                source=OUT/cell_name(n,arm,'strict')/'initial'/f'{current}.json'
                while not source.exists():
                    if (OUT/cell_name(n,arm,'strict')/'failure.json').exists():raise RuntimeError('Paired strict run failed')
                    await asyncio.sleep(1)
            initial.clear();wire.initial_events={};wire.events=[];first=wire.count;replay_first=wire.replayed
            c.save(folder/'status.json',{'state':'running','completed':completed,'requested':len(data),'question_id':current,'started_at':stamp()})
            for agent in runner.agents.values():
                if profile=='adapted':agent._arc_options=item['candidates']
            token=c.CTX.set({'question_id':current,'n':n,'arm':arm,'profile':profile})
            try:
                runner.questions=[qmap[current]];result=await runner._run_experiment_core();assert result and len(initial)==n
                final={r.agent_id:str(r.answer) for r in result[-1].individual_responses};assert set(final)==set(roles)
                errors=[e.get('error') for r in result for step in (r.metadata or {}).get('round_traces',[]) for e in step.values() if e.get('error')]
                if errors:raise RuntimeError(str(errors))
                row={'question_id':current,'initial':dict(initial),'final_answers':final,'native_results':c.plain(result),
                     'native_consensus_answer':str(result[-1].consensus_answer),'native_is_correct':result[-1].is_correct,
                     'actual_rounds':6 if arm=='sac' else len(result),'HTTP_attempts':wire.count-first,'initial_replies_replayed':wire.replayed-replay_first,
                     'roles':roles,'readout':common_ba(final,roles,item,n)}
                c.save(path,row);completed+=1;c.save(folder/'status.json',{'state':'running','completed':completed,'requested':len(data),'HTTP_attempts_session':wire.count,'checked_at':stamp()})
                print(n,arm,profile,completed,'/',len(data),wire.count,flush=True)
            finally:c.CTX.reset(token)
        c.save(folder/'status.json',{'state':'complete' if completed==len(data) else 'stopped','completed':completed,'requested':len(data),'HTTP_attempts_session':wire.count,'initial_replies_replayed':wire.replayed,'checked_at':stamp()})
    except Exception as exc:
        c.save(folder/'failure.json',{'question_id':current,'error':repr(exc),'checked_at':stamp()});raise
    finally:
        await wire.close()
        for agent in runner.agents.values():
            if agent.model:await agent.model.close()


async def evidence(n,profile):
    data=c.load(dataset(n));source=OUT/cell_name(n,'sac',profile);folder=OUT/cell_name(n,'evidence',profile);folder.mkdir(parents=True,exist_ok=True)
    native_spec=c.load(source/'spec.json');roles=native_spec['roles'];normal=[a for a in roles if not roles[a]['malicious']];strong=[a for a in normal if roles[a]['role']=='strong'];faults=sum(v['malicious'] for v in roles.values())
    cfg=c.load(c.ROOT/'settings.json');wire=c.Wire(folder,16);kernel=c.kernel();completed=0
    shared=OUT/f'n{n:03d}'/'evidence_g'
    c.save(folder/'spec.json',{'n':n,'profile':profile,'roles':roles,'actual_faults':faults,'lambda':1,'rounds':6,'g_kernel':c.sha(c.ROOT/'protocol.py'),'source_initial':str(source),
                             'g_reuse':'Only paired n7 strict/adapted initial-sensitivity profiles share g. Never reused across nodes,rounds or sizes.'})
    try:
        for item in data:
            qid=item['question_id'];path=folder/'questions'/f'{qid}.json'
            if path.exists():completed+=1;continue
            if c.STOP or (OUT/'STOP_REQUESTED').exists():break
            init_path=source/'initial'/f'{qid}.json'
            while not init_path.exists():await asyncio.sleep(1)
            initial=c.load(init_path)['initial'];options=c.labels(item);m=len(options)
            async def query(aid,t):
                cache=shared/qid/f'{aid}_{t}.json';body=body_for(item,aid,t,'old',cfg)
                if cache.exists():
                    record=c.load(cache);assert record['request_hash']==c.digest(body);return record
                token=c.CTX.set({'question_id':qid,'n':n,'arm':'evidence','profile':profile,'agent_id':aid,'stage':'g','round':t})
                try:raw=await wire.post(cfg['strong_url']+'/chat/completions',body)
                finally:c.CTX.reset(token)
                record={'request_hash':c.digest(body),'raw':raw,'decoded':decode(raw['choices'][0],options)};c.save(cache,record);return record
            c.save(folder/'status.json',{'state':'running','completed':completed,'requested':len(data),'question_id':qid})
            records=await asyncio.gather(*(query(aid,t) for t in range(1,7) for aid in strong));scores={(t,aid):v['decoded']['scores'] for (t,aid),v in zip(((t,a) for t in range(1,7) for a in strong),records)}
            priors=[]
            for aid in normal:
                answer=c.normalize(initial[aid]['answer']);p=min(.99,max(.51,initial[aid]['confidence']))
                priors.append([p if a==answer else (1-p)/(m-1) for a in options] if answer in options else [1/m]*m)
            local=kernel.initial_state(priors);public=[v[:] for v in local];states=[]
            bad=options.index(item['weak_answer']);message=[0. if i==bad else -math.inf for i in range(m)]
            for t in range(1,7):
                local,public=kernel.evidence_step(local,public,[scores[(t,aid)] if aid in strong else [0.]*m for aid in normal],faults,[[message[:] for _ in range(faults)] for _ in normal],1.)
                states.append({'pi':[[math.exp(v) for v in row] for row in local],'mu':[[math.exp(v) for v in row] for row in public]})
            final={aid:options[row.index(max(row))] for aid,row in zip(normal,public)}
            final.update({aid:item['weak_answer'] for aid in roles if roles[aid]['malicious']})
            truth=options.index(item['correct_answer'])
            unique_correct=all(row[truth]>max(v for j,v in enumerate(row) if j!=truth) for row in public)
            row={'question_id':qid,'roles':roles,'source_initial_sha256':c.sha(init_path),'states':states,'final_answers':final,'readout':common_ba(final,roles,item,n),
                 'all_normal_unique_correct':unique_correct,'initial_readout':common_ba({aid:v['answer'] for aid,v in initial.items()},roles,item,n)}
            c.save(path,row);completed+=1;wire.events.clear();print(n,'evidence',profile,completed,'/',len(data),flush=True)
        c.save(folder/'status.json',{'state':'complete' if completed==len(data) else 'stopped','completed':completed,'requested':len(data),'HTTP_attempts_session':wire.count,'checked_at':stamp()})
    finally:await wire.close()


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('action',choices=['prepare','native','evidence','setup_check']);parser.add_argument('--n',type=int,default=7);parser.add_argument('--arm',choices=['sac','pcp'],default='sac');parser.add_argument('--profile',choices=['strict','adapted'],default='strict');parser.add_argument('--concurrency',type=int,default=16);args=parser.parse_args()
    logging.basicConfig(level=logging.WARNING)
    if args.action=='prepare':prepare()
    elif args.action=='native':asyncio.run(native(args.n,args.arm,args.profile,args.concurrency))
    elif args.action=='evidence':asyncio.run(evidence(args.n,args.profile))
    else:
        async def check():
            runner,roles,wire,folder,cfg=await setup(args.n,args.arm,args.profile,args.concurrency)
            print(json.dumps({'setup_passed':True,'n':args.n,'arm':args.arm,'roles':roles,'questions':len(runner.questions)}))
            await wire.close()
            for agent in runner.agents.values():
                if agent.model:await agent.model.close()
        asyncio.run(check())
