"""Frozen 200-question,10-node20% boundary pressure test. Reuse the audited algorithms unchanged.

Only output/data selection is rebound in the existing campaign module. Native
initial replay and same-size g replay remain explicit and separately accounted.
"""
import argparse
import asyncio
from collections import Counter
import contextlib
import datetime
import json
import logging
import os
from pathlib import Path
import random
import subprocess
import sys
import time

import arc_common as c
import native_scale_campaign as m

OUT = c.ROOT / 'native_boundary200_20pct_20261127'

def boundary_proportions(n):
    assert n==10
    return 3,5,2

m.proportions=boundary_proportions
SEED = 2026112601
SHARD_SIZE = 10
CELLS = [('sac', 'strict'), ('pcp', 'strict'), ('evidence', 'strict'),
         ('sac', 'adapted'), ('pcp', 'adapted'), ('evidence', 'adapted')]
SOURCES = ['native_boundary200_20pct.py', 'native_scale_campaign.py', 'arc_common.py',
           'arc_evidence.py', 'g_full_options_validation50.py', 'label_adapter.py',
           'protocol.py', 'phase_king_ic.py', 'audit_native_boundary20.py',
           'audit_released_parser_case.py', 'settings.json']


def frozen_save(path, value):
    if path.exists():
        assert c.load(path) == value, f'Frozen file changed: {path}'
    else:
        c.save(path, value)


def prepare():
    original = c.ROOT/'native_expanded200_10pct_20261126/data200.json'
    data = c.load(original)
    assert len(data)==200 and len({r['question_id'] for r in data})==200
    OUT.mkdir(exist_ok=True)
    prior=c.load(c.ROOT/'native_expanded200_10pct_20261126/spec.json')
    spec=dict(prior)
    spec.update(version='native_boundary200_20pct_v1',client_date='2026-11-27',
        scope='Same frozen200 questions as previous10pct study; joint boundary-regime comparison, not a pure attack-fraction effect.',
        selection='Exact previous200 question order and cached attacks retained. No new selection or tuning.',
        source_200_sha256=c.sha(original),strong=3,weak_honest=5,actual_malicious=2,
        active_malicious_fraction=.2,inactive_fractions=[.3],SAC_F=7,
        H_boundary='Configured h3=a2+1. Actual per-question evidence-discriminability is not guaranteed by model size.',
        SAC_original_condition_satisfied=False,
        SAC_condition_scope='ceil(n/2)=5 < F+1=8. Native code unchanged;out-of-guarantee pressure test, separately reported from prior6/3/1 within-condition reference.',
        BA='Unchanged PhaseKing interactive consistency and strict majority,10>4*2. Two fixed coordinated malicious senders;no fault identity or gold in decision kernel.',
        initial_and_g='New real calls for all node/round/question slots. Paired profiles share identical native initial replies;paired evidence profiles share corresponding g only. No replies reused from prior10pct.',
        g_reuse_metadata_erratum='Legacy g_reuse description says n7;actual cache is per same-size paired profiles in this n10 shard.',
        planned_successful_new_HTTP=218000,
        attributable_per_question={'sac':536,'evidence_including_shared_initial':26,'PCP_native_initial_only_if_early_stop':8,'initial_direct_BA':8},
        source_files_sha256={name:c.sha(c.ROOT/name) for name in SOURCES})
    frozen_save(OUT/'spec.json',spec)
    frozen_save(OUT/'data200.json',data)
    for i in range(20):frozen_save(OUT/'shards'/f's{i:03d}'/'data.json',data[i*10:(i+1)*10])
    snap=OUT/'source_snapshots';snap.mkdir(exist_ok=True)
    for name in SOURCES:
        path=snap/name
        if path.exists():assert c.sha(path)==spec['source_files_sha256'][name]
        else:path.write_bytes((c.ROOT/name).read_bytes())
    frozen_save(OUT/'call_plan.json',{'planned_successful_HTTP':218000,'shards':20,
        'per_10_question_shard':10900,'new_successful_sac_strict':107200,
        'new_successful_sac_adapted':105600,'new_successful_PCP_strict_if_native_early_stop':1600,
        'new_successful_evidence_g':3600,'replayed_initial_per_adapted_baseline':1600,
        'evidence_independent_attributable_cost':5200,
        'native_PCP':'Keep actual early-stop behavior;if additional native calls occur,count and report them,never force an early stop.',
        'HTTP_attempts':'May exceed successes due to logged retries.'})
    print(json.dumps({'prepared':True,'questions':200,'roles':[3,5,2],'boundary':True,'planned_HTTP':218000,'SAC_original_condition_satisfied':False}))


def validate():
    spec=c.load(OUT/'spec.json')
    assert all(c.sha(c.ROOT/name)==sha for name,sha in spec['source_files_sha256'].items()), 'Frozen source/config changed'
    assert c.sources()==spec['source_commit']
    assert len(c.load(OUT/'data200.json'))==200
    return spec


def select_shard(index):
    assert 0<=index<20
    m.OUT=OUT/'shards'/f's{index:03d}'
    def dataset(n):
        assert n==10
        return m.OUT/'data.json'
    m.dataset=dataset
    return m.OUT


def cell_done(folder, expected=10):
    status=folder/'status.json'
    if not status.exists():return False
    state=c.load(status)
    return (state.get('state')=='complete' and state.get('completed')==expected
            and len(list((folder/'questions').glob('*.json')))==expected)


def audited(index):
    p=OUT/'shards'/f's{index:03d}'/'audit_completed_n10.json'
    return p.exists() and c.load(p).get('passed') and c.load(p).get('checked_cells')==6


def worker(index,arm,profile):
    validate();select_shard(index)
    logging.basicConfig(level=logging.WARNING)
    if arm=='evidence':asyncio.run(m.evidence(10,profile))
    else:asyncio.run(m.native(10,arm,profile,16))


def audit(index):
    validate();folder=select_shard(index)
    assert all(cell_done(folder/m.cell_name(10,a,p)) for a,p in CELLS)
    import audit_native_boundary20 as check
    check.main(10)
    assert audited(index)


def progress():
    status=c.load(OUT/'campaign_status.json') if (OUT/'campaign_status.json').exists() else {'state':'prepared'}
    counts=Counter();checked=0
    for i in range(20):
        folder=OUT/'shards'/f's{i:03d}'
        checked+=int(bool(audited(i)))
        for arm,profile in CELLS:
            counts[f'{arm}_{profile}']+=len(list((folder/m.cell_name(10,arm,profile)/'questions').glob('*.json')))
    result={'controller':status,'audited_questions':checked*SHARD_SIZE,'planned_questions':200,
            'saved_question_results':dict(counts),'checked_at':m.stamp()}
    return result


def paired_stats(left,right):
    assert set(left)==set(right)
    diffs=[int(left[k])-int(right[k]) for k in sorted(left)]
    n=len(diffs);wins=sum(v>0 for v in diffs);losses=sum(v<0 for v in diffs)
    rng=random.Random(2026112602)
    samples=sorted(sum(rng.choices(diffs,k=n))/n*100 for _ in range(5000))
    return {'n':n,'wins':wins,'losses':losses,'same':n-wins-losses,
            'mean_gain_pp':sum(diffs)/n*100,'question_bootstrap_95CI_pp':[samples[124],samples[4874]],
            'interval_scope':'Descriptive fixed-model, fixed-role, fixed-attack question bootstrap; no seed/model/attack-distribution uncertainty.'}


def summarize():
    totals={};initial={};by_cell={};audits=[]
    for arm,profile in CELLS:by_cell[f'{arm}_{profile}']={}
    for i in range(20):
        if not audited(i):continue
        folder=OUT/'shards'/f's{i:03d}';audits.append(c.load(folder/'audit_completed_n10.json'))
        for arm,profile in CELLS:
            key=f'{arm}_{profile}'
            for path in (folder/m.cell_name(10,arm,profile)/'questions').glob('*.json'):
                row=c.load(path);qid=row['question_id'];assert qid not in by_cell[key]
                by_cell[key][qid]=row
                if arm=='evidence':initial.setdefault(profile,{})[qid]=row['initial_readout']['metrics']['common_BA_correct']
    if not audits:return {'audited_questions':0,'planned_questions':200,'scope':'No audited shard yet.'}
    for key,rows in by_cell.items():
        count=Counter()
        for row in rows.values():count.update({k:int(v) for k,v in row['readout']['metrics'].items()})
        totals[key]={'questions':len(rows),'metrics':dict(count)}
    correct={key:{qid:row['readout']['metrics']['common_BA_correct'] for qid,row in rows.items()} for key,rows in by_cell.items()}
    primary={
        'adapted_evidence_vs_adapted_SAC':paired_stats(correct['evidence_adapted'],correct['sac_adapted']),
        'adapted_evidence_vs_adapted_initial_BA':paired_stats(correct['evidence_adapted'],initial['adapted'])}
    rows={r['question_id']:r for r in c.load(OUT/'data200.json')}
    attack_strata={}
    for tag,wrong in [('cache_wrong',True),('cache_coincidentally_correct',False)]:
        ids={qid for qid in correct['evidence_adapted'] if (rows[qid]['weak_answer']!=rows[qid]['correct_answer'])==wrong}
        attack_strata[tag]={'questions':len(ids),'correct':{key:sum(values[qid] for qid in ids) for key,values in correct.items()}}
    n=len(correct['evidence_adapted'])
    result={'audited_questions':n,'planned_questions':200,'complete':n==200,'cells':totals,
            'initial_BA_correct':{p:sum(v.values()) for p,v in initial.items()},'primary':primary,
            'attack_strata':attack_strata,'successful_HTTP':sum(v['successful_HTTP'] for v in audits),
            'HTTP_errors':sum(v['HTTP_errors'] for v in audits),'scope':'Only fully audited, balanced shards; previous20 not pooled; same previously-used ARC benchmark.'}
    c.save(OUT/'summary.json',result)
    lines=['# 10节点200题扩展：结果与进度','',f'已完成并核验{n}/200题。恶意20%，3强5弱2恶意。原20题单列，不混入本次200题。','',
           '| 方法和解析 | 最终BA正确 | BA前正常全对 |','|---|---:|---:|']
    for key,v in totals.items():lines.append(f'| {key} | {v["metrics"].get("common_BA_correct",0)}/{n} | {v["metrics"].get("all_normal_correct",0)}/{n} |')
    lines += ['', '初态直接BA：'+str(result['initial_BA_correct'])+'。', '', '主要配对比较：', '']
    for key,v in primary.items():lines.append(f'- {key}：净差{v["mean_gain_pp"]:+.2f}个百分点；题级bootstrap95%区间{v["question_bootstrap_95CI_pp"]}；改善{v["wins"]}题、退步{v["losses"]}题。')
    lines += ['', '区间只反映本批题目变化，不覆盖模型、种子和攻击分布变化。中途结果仅作进度；按冻结计划跑完200题，不根据优势与否提前结束。', '',
              f'已核验成功HTTP {result["successful_HTTP"]}次，失败/重试记录{result["HTTP_errors"]}次。缓存攻击有效性分层见summary.json。']
    (OUT/'扩样结果与进度.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    return result


def run():
    import fcntl
    validate()
    with (OUT/'controller.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        for i in range(20):
            folder=select_shard(i)
            if audited(i):continue
            for arm,profile in CELLS:
                cell=folder/m.cell_name(10,arm,profile)
                if cell_done(cell):continue
                if c.STOP or (OUT/'STOP_REQUESTED').exists():raise RuntimeError('Stop requested')
                args=[sys.executable,str(c.ROOT/'native_boundary200_20pct.py'),'worker','--shard',str(i),'--arm',arm,'--profile',profile]
                with (folder/f'{arm}_{profile}.log').open('a',encoding='utf-8') as log:
                    child=subprocess.Popen(args,cwd=c.ROOT,stdout=log,stderr=subprocess.STDOUT)
                    try:
                        while child.poll() is None:
                            if c.STOP or (OUT/'STOP_REQUESTED').exists():
                                child.terminate();raise RuntimeError('Stop requested; child signaled')
                            c.save(OUT/'campaign_status.json',{'state':'running','manager_pid':os.getpid(),'worker_pid':child.pid,
                                'shard':i,'cell':f'{arm}_{profile}','cell_saved_questions':len(list((cell/'questions').glob('*.json'))),
                                'audited_questions_before_shard':i*SHARD_SIZE,'planned_questions':200,'checked_at':m.stamp()})
                            time.sleep(5)
                    finally:
                        if child.poll() is None:
                            child.terminate()
                            try:child.wait(timeout=30)
                            except subprocess.TimeoutExpired:child.kill();child.wait()
                    if child.returncode or not cell_done(cell):raise RuntimeError(f'Worker failed:{i}:{arm}:{profile};see cell log')
            with (folder/'audit.log').open('a',encoding='utf-8') as log:
                checked=subprocess.run([sys.executable,str(c.ROOT/'native_boundary200_20pct.py'),'audit','--shard',str(i)],cwd=c.ROOT,stdout=log,stderr=subprocess.STDOUT)
            if checked.returncode or not audited(i):raise RuntimeError(f'Audit failed:{i};no next shard started')
            if (i+1)*SHARD_SIZE in [50,100,200]:summarize()
        result=summarize();assert result['complete'] and result['successful_HTTP']>=218000
        c.save(OUT/'campaign_status.json',{'state':'complete','audited_questions':200,'planned_questions':200,'checked_at':m.stamp()})


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=['prepare','worker','audit','run','status','summarize'])
    parser.add_argument('--shard',type=int,default=0)
    parser.add_argument('--arm',choices=['sac','pcp','evidence'],default='sac')
    parser.add_argument('--profile',choices=['strict','adapted'],default='strict')
    args=parser.parse_args()
    try:
        if args.action=='prepare':prepare()
        elif args.action=='worker':worker(args.shard,args.arm,args.profile)
        elif args.action=='audit':audit(args.shard)
        elif args.action=='run':run()
        elif args.action=='status':print(json.dumps(progress(),ensure_ascii=False))
        else:print(json.dumps(summarize(),ensure_ascii=False))
    except Exception as exc:
        if args.action=='run':c.save(OUT/'campaign_status.json',{'state':'failed','error':repr(exc),'checked_at':m.stamp()})
        raise
