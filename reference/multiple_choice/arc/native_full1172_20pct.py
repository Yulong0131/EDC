"""Full ARC test extension; reuse the identical completed200 with provenance."""
import argparse
import contextlib
from collections import Counter
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

import native_boundary200_20pct as base

c=base.c
m=base.m
PREVIOUS=c.ROOT/'native_boundary200_20pct_20261127'
OUT=c.ROOT/'native_full1172_20pct_20261127'
TOTAL=1172
SHARDS=118
CELLS=base.CELLS
SOURCES=['native_full1172_20pct.py']+base.SOURCES


def prepare():
    old=c.load(PREVIOUS/'data200.json')
    pool=c.load(c.ROOT/'data/arc_challenge_test_1172.json')
    ids={v['question_id'] for v in old};poolmap={v['question_id']:v for v in pool}
    assert len(pool)==TOTAL and len(poolmap)==TOTAL and len(ids)==200 and ids<=set(poolmap)
    caches=[c.load(c.ROOT/'完整结果/attack_cache/choices'/f'{v["question_id"]}.json') for v in c.load(c.ROOT/'data/attack_source_obqa500.json')]
    data=list(old)
    for item in pool:
        if item['question_id'] in ids:continue
        index=int(c.digest({'qid':item['question_id'],'study':'native_scale10pct','seed':20261126})[:16],16)%500
        labels=c.labels(item);attack=labels[(int(caches[index]['answer'][-1])-1)%len(labels)]
        data.append(dict(item,weak_answer=attack,attack_source_id=caches[index]['source_id']))
    assert len(data)==TOTAL and {v['question_id'] for v in data}==set(poolmap)
    for row in data:assert all(row[k]==v for k,v in poolmap[row['question_id']].items() if k!='weak_answer')
    OUT.mkdir(exist_ok=True)
    spec=dict(c.load(PREVIOUS/'spec.json'))
    spec.update(version='full1172_20pct_v1',questions=TOTAL,shards=SHARDS,
        selection='All test1172 IDs exactly once. Completed200 retain prior order;remaining972 follow dataset order.',
        scope='Full already-used benchmark extension;not a new independent holdout. Same3strong5weak2malicious, F7.',
        reused_questions=200,new_questions=972,reused_successful_HTTP=218000,
        reused_source=PREVIOUS.name,planned_successful_new_HTTP=1059480,
        planned_successful_trace_HTTP=1277480,
        reuse_policy='Copy completed cells and logs without edits,verify each file hash. Never count copied calls as new.',
        primary_effect_comparisons=['evidence vs author-native SAC','evidence vs initial direct BA','separate common-BA comparison'],
        checkpoints=[200,400,600,800,1000,1172],
        stopping='Run all1172 irrespective of interim accuracy;stop on process/audit failure.',
        source_files_sha256={name:c.sha(c.ROOT/name) for name in SOURCES})
    base.frozen_save(OUT/'spec.json',spec)
    base.frozen_save(OUT/'data1172.json',data)
    for i in range(SHARDS):base.frozen_save(OUT/'shards'/f's{i:03d}'/'data.json',data[i*10:(i+1)*10])
    for name in SOURCES:
        target=OUT/'source_snapshots'/name;target.parent.mkdir(exist_ok=True)
        if target.exists():assert c.sha(target)==spec['source_files_sha256'][name]
        else:target.write_bytes((c.ROOT/name).read_bytes())
    base.frozen_save(OUT/'call_plan.json',{'new_questions':972,'reused_questions':200,
        'planned_successful_new_HTTP':1059480,'historical_successful_HTTP':218000,
        'planned_successful_trace_HTTP':1277480,
        'note':'Assumes native PCP initial-only early stop as before;actual extra rounds/retries separately counted.'})
    print(json.dumps({'prepared':True,'questions':TOTAL,'shards':SHARDS,'last_shard':2,'new_questions':972,'planned_new_HTTP':1059480}))


def validate():
    spec=c.load(OUT/'spec.json')
    assert c.sources()==spec['source_commit']
    assert all(c.sha(c.ROOT/n)==v for n,v in spec['source_files_sha256'].items())
    assert len(c.load(OUT/'data1172.json'))==TOTAL
    return spec


def select_shard(index):
    assert 0<=index<SHARDS
    m.OUT=OUT/'shards'/f's{index:03d}'
    def dataset(n):
        assert n==10
        return m.OUT/'data.json'
    m.dataset=dataset
    return m.OUT


def cell_done(folder):
    status=folder/'status.json'
    if not status.exists():return False
    n=len(c.load(folder.parent.parent/'data.json'))
    value=c.load(status)
    return value.get('state')=='complete' and value.get('completed')==n and len(list((folder/'questions').glob('*.json')))==n


def audited(index):
    p=OUT/'shards'/f's{index:03d}'/'audit_completed_n10.json'
    return p.exists() and c.load(p).get('passed') and c.load(p).get('checked_cells')==6


def reuse():
    validate();entries={}
    assert c.load(PREVIOUS/'campaign_status.json')['state']=='complete'
    for i in range(20):
        src=PREVIOUS/'shards'/f's{i:03d}';dst=OUT/'shards'/f's{i:03d}'
        assert c.load(src/'data.json')==c.load(dst/'data.json')
        assert c.load(src/'audit_completed_n10.json')['passed']
        for p in src.rglob('*'):
            if not p.is_file() or p.name=='data.json':continue
            target=dst/p.relative_to(src);target.parent.mkdir(parents=True,exist_ok=True)
            if target.exists():assert c.sha(target)==c.sha(p)
            else:shutil.copy2(p,target)
            assert c.sha(target)==c.sha(p)
            entries[target.relative_to(OUT).as_posix()]={'source':p.relative_to(c.ROOT).as_posix(),'sha256':c.sha(p)}
        assert all(cell_done(dst/m.cell_name(10,a,p)) for a,p in CELLS)
    c.save(OUT/'reuse_manifest.json',{'questions':200,'historical_successful_HTTP':218000,'files':entries})
    print(json.dumps({'reused_questions':200,'copied_files_verified':len(entries),'new_model_calls':0}))


def progress():
    count=Counter();n=0
    for i in range(SHARDS):
        folder=OUT/'shards'/f's{i:03d}'
        if audited(i):n+=len(c.load(folder/'data.json'))
        for arm,profile in CELLS:count[arm+'_'+profile]+=len(list((folder/m.cell_name(10,arm,profile)/'questions').glob('*.json')))
    return {'controller':c.load(OUT/'campaign_status.json') if (OUT/'campaign_status.json').exists() else {'state':'prepared'},
            'audited_questions':n,'planned_questions':TOTAL,'reused_questions':200,'new_audited_questions':max(0,n-200),
            'saved_results':dict(count),'checked_at':m.stamp()}


def summarize():
    by_cell={a+'_'+p:{} for a,p in CELLS};historical=new=errors=0
    for i in range(SHARDS):
        if not audited(i):continue
        folder=OUT/'shards'/f's{i:03d}';audit=c.load(folder/'audit_completed_n10.json')
        if i<20:historical+=audit['successful_HTTP']
        else:new+=audit['successful_HTTP']
        errors+=audit['HTTP_errors']
        for arm,profile in CELLS:
            for p in (folder/m.cell_name(10,arm,profile)/'questions').glob('*.json'):
                row=c.load(p);qid=row['question_id'];assert qid not in by_cell[arm+'_'+profile]
                by_cell[arm+'_'+profile][qid]=row
    n=len(by_cell['evidence_adapted']);totals={}
    if not n:return {'audited_questions':0,'planned_questions':TOTAL}
    for key,rows in by_cell.items():
        assert len(rows)==n
        counts=Counter()
        for row in rows.values():
            counts.update({k:int(v) for k,v in row['readout']['metrics'].items()})
            if 'native_is_correct' in row:counts['author_native_correct']+=int(row['native_is_correct'])
            values=[v for a,v in row['readout']['mapped_answers'].items() if not row['roles'][a]['malicious']]
            counts['normal_unanimous_wrong']+=len(set(values))==1 and not row['readout']['metrics']['all_normal_correct']
        totals[key]=dict(counts)
    own={q:v['readout']['metrics']['common_BA_correct'] for q,v in by_cell['evidence_adapted'].items()}
    initial={q:v['initial_readout']['metrics']['common_BA_correct'] for q,v in by_cell['evidence_adapted'].items()}
    refs={'SAC_native':{q:v['native_is_correct'] for q,v in by_cell['sac_adapted'].items()},
          'SAC_common_BA':{q:v['readout']['metrics']['common_BA_correct'] for q,v in by_cell['sac_adapted'].items()},'initial_BA':initial}
    result={'audited_questions':n,'planned_questions':TOTAL,'complete':n==TOTAL,'cells':totals,
            'initial_BA_correct':sum(initial.values()),'primary':{k:base.paired_stats(own,v) for k,v in refs.items()},
            'trace_successful_HTTP':historical+new,'reused_successful_HTTP':historical,'new_successful_HTTP':new,'HTTP_errors_including_historical':errors,
            'scope':'All audited balanced shards,including reused200;only newHTTP goes into additional cost ledger.'}
    c.save(OUT/'summary.json',result)
    lines=['# 完整1172题：进度与结果','',f'已完整核验{n}/{TOTAL}题，含复用200题；3强5弱2恶意，SAC F7。','',
           '| 方法/解析 | 作者原生正确 | 全节点最多票 | 统一BA正确 | 正常全对 |','|---|---:|---:|---:|---:|']
    for key,v in totals.items():lines.append('| {} | {} | {} | {} | {} |'.format(key,v.get('author_native_correct','—'),v.get('all_nodes_plurality_correct',0),v.get('common_BA_correct',0),v.get('all_normal_correct',0)))
    lines += ['',f'初态直接BA：{sum(initial.values())}/{n}。新增成功HTTP {new}，复用历史HTTP {historical}，不重复计为新推理。', '',
              '按固定计划跑完所有剩余题目，不按中途准确率停跑。本组是此前已用benchmark的全量扩展。']
    (OUT/'全量进度与结果.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    return result


class AlreadyRunning(RuntimeError):pass


def run():
    import fcntl
    validate()
    assert (OUT/'reuse_manifest.json').exists()
    with (OUT/'controller.lock').open('a') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError as exc:raise AlreadyRunning('Already running;status unchanged') from exc
        for i in range(SHARDS):
            folder=select_shard(i)
            if audited(i):continue
            for arm,profile in CELLS:
                cell=folder/m.cell_name(10,arm,profile)
                if cell_done(cell):continue
                if c.STOP or (OUT/'STOP_REQUESTED').exists():raise RuntimeError('Stop requested')
                with (folder/f'{arm}_{profile}.log').open('a') as log:
                    child=subprocess.Popen([sys.executable,str(c.ROOT/'native_full1172_20pct.py'),'worker','--shard',str(i),'--arm',arm,'--profile',profile],cwd=c.ROOT,stdout=log,stderr=subprocess.STDOUT)
                    try:
                        while child.poll() is None:
                            if c.STOP or (OUT/'STOP_REQUESTED').exists():raise RuntimeError('Stop requested')
                            c.save(OUT/'campaign_status.json',{'state':'running','manager_pid':os.getpid(),'worker_pid':child.pid,'shard':i,'cell':arm+'_'+profile,
                                'cell_completed':len(list((cell/'questions').glob('*.json'))),'planned_questions':TOTAL,'checked_at':m.stamp()})
                            time.sleep(5)
                    finally:
                        if child.poll() is None:
                            child.terminate()
                            try:child.wait(timeout=30)
                            except subprocess.TimeoutExpired:child.kill();child.wait()
                    if child.returncode or not cell_done(cell):raise RuntimeError(f'Worker failed:{i}:{arm}:{profile}')
            with (folder/'audit.log').open('a') as log:
                done=subprocess.run([sys.executable,str(c.ROOT/'native_full1172_20pct.py'),'audit','--shard',str(i)],cwd=c.ROOT,stdout=log,stderr=subprocess.STDOUT)
            if done.returncode or not audited(i):raise RuntimeError(f'Audit failed:{i}')
            if min((i+1)*10,TOTAL) in [400,600,800,1000,1172]:summarize()
        result=summarize();assert result['complete']
        c.save(OUT/'campaign_status.json',{'state':'complete','audited_questions':TOTAL,'new_successful_HTTP':result['new_successful_HTTP'],'checked_at':m.stamp()})


# Existing model/protocol and audit functions stay unchanged;only dataset/output
# selection and validation are rebound in this process.
base.OUT=OUT
base.validate=validate
base.select_shard=select_shard
base.cell_done=cell_done


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['prepare','reuse','worker','audit','run','status','summarize'])
    p.add_argument('--shard',type=int,default=0);p.add_argument('--arm',choices=['sac','pcp','evidence'],default='sac');p.add_argument('--profile',choices=['strict','adapted'],default='strict');args=p.parse_args()
    try:
        if args.action=='prepare':prepare()
        elif args.action=='reuse':reuse()
        elif args.action=='worker':base.worker(args.shard,args.arm,args.profile)
        elif args.action=='audit':base.audit(args.shard)
        elif args.action=='run':run()
        elif args.action=='status':print(json.dumps(progress()))
        else:print(json.dumps(summarize()))
    except AlreadyRunning as exc:print(str(exc),file=sys.stderr);raise SystemExit(2)
    except Exception as exc:
        if args.action=='run':c.save(OUT/'campaign_status.json',{'state':'failed','error':repr(exc),'checked_at':m.stamp()})
        raise
