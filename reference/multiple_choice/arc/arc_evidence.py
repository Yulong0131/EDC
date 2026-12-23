"""Evidence learning on all native ARC options, no generated candidate pool."""
import argparse,asyncio,os,time
from collections import Counter
import arc_common as c

def decode(choice,options):
    answer='__ABSTAIN__';reason='non_stop_unavailable';evidence=''
    if choice.get('finish_reason')=='stop':
        try:
            p=c.json.loads(choice['message']['content']);answer=c.normalize(p['answer']);assert answer in options+['__abstain__'] and isinstance(p['evidence'],str)
            evidence=p['evidence'];reason='model_abstained' if answer=='__abstain__' else 'available'
        except (ValueError,TypeError,KeyError,AssertionError):answer='__abstain__';reason='format_unavailable'
    return {'answer':answer,'scores':[float(v==answer) for v in options] if answer in options else [0.]*len(options),
      'reason':reason,'finish_reason':choice.get('finish_reason'),'evidence':evidence}

def evaluate(initial,trace,roles,item,mode):
    k=c.kernel();options=c.labels(item);m=len(options);ids=[a for a in roles if not roles[a]['malicious']];mal=next(a for a in roles if roles[a]['malicious']);priors=[]
    for aid in ids:
        answer=c.normalize(initial[aid]['answer']);p=min(.99,max(.51,initial[aid]['confidence']))
        priors.append([p if a==answer else (1-p)/(m-1) for a in options] if answer in options else [1/m]*m)
    local=k.initial_state(priors);public=[v.copy() for v in local];states=[]
    bad=options.index(item['weak_answer']);message=[0. if i==bad else -c.math.inf for i in range(m)]
    for step in trace:
        scores=[entry['scores'] if mode=='raw' or roles[aid]['role']=='strong' else [0.]*m for aid,entry in zip(ids,step)]
        local,public=k.evidence_step(local,public,scores,1,[[message] for _ in ids],learning_rate=1.)
        states.append({'pi':[[c.math.exp(v) for v in p] for p in local],'mu':[[c.math.exp(v) for v in p] for p in public]})
    output=local if mode=='local_only_zero' else public
    answers={a:options[v.index(max(v))] for a,v in zip(ids,output)};answers[mal]=item['weak_answer']
    return {'states':states,'final_answers':answers,'metrics':c.metrics(answers,initial,item['correct_answer'],roles,options,item['weak_answer'])}

def summary(rows,requested):
    out={'completed':len(rows),'requested':requested,'candidate_counts':dict(Counter(str(r['candidate_count']) for r in rows)),
      'source_answer_parse_invalid':sum(r['invalid_initial_answers'] for r in rows),
      'score_reason_counts':dict(Counter(e['reason'] for r in rows for step in r['trace'] for e in step)),
      'central_strong_vote_correct':sum(r['central_strong_vote']==r['gold'] for r in rows),'methods':{}}
    for mode in ['zero','raw','local_only_zero']:
        totals=Counter()
        for row in rows:totals.update({k:int(v) for k,v in row['results'][mode]['metrics'].items()})
        out['methods'][mode]=dict(totals)
    return out

async def run(split,limit,stream):
    c.sources();cfg=c.load(c.ROOT/'settings.json');folder=c.run_dir(split);data=c.load(folder/'data.json');n=len(data);output=folder/'results/evidence'
    while not (folder/'results/sac/spec.json').exists():
        if c.STOP or (c.ROOT/'STOP_REQUESTED').exists():return
        if not stream:raise RuntimeError('Missing native SAC initialization bank')
        await asyncio.sleep(5)
    roles=c.load(folder/'results/sac/spec.json')['roles'];ids=[a for a in roles if not roles[a]['malicious']]
    wire=c.Wire(output,cfg['evidence_http_concurrency'])
    identity={'version':'arc_given_options_v1','source_commit':c.sources(),'dataset_sha256':c.sha(folder/'data.json'),'kernel_sha256':c.sha(c.ROOT/'protocol.py'),
      'driver_sha256':c.sha(__file__),'common_driver_sha256':c.sha(c.ROOT/'arc_common.py'),'hypotheses':'Every original option, using the actual3/4/5 choices; no candidate generation and no gold inserted',
      'lambda':1,'rounds':6,'modes':['zero','raw','local_only_zero'],'score_generation':{'max_tokens':1000,'evidence_max_length':300,'temperature':.1},
      'initialization':'Reuse this same-question native SAC real initial output; confidence .51..99, rest uniform; invalid label -> uniform with audit',
      'malicious':'Same externally cached valid label as native baselines, probability1 on its label','BA':'OM1 added readout, fixed cached adversary, abstention tie default; original option space retained for learning'}
    if (output/'spec.json').exists():assert c.load(output/'spec.json')==identity
    else:c.save(output/'spec.json',identity)
    async def query(item,aid,t):
        options=c.labels(item);path=output/'scores'/item['question_id']/(aid+'_'+str(t)+'.json')
        strong=roles[aid]['role']=='strong';model=cfg['strong_model'] if strong else cfg['weak_model'];url=cfg['strong_url'] if strong else cfg['weak_url']
        body={'model':model,'messages':[{'role':'system','content':'Read the question and its given options. Select the best original option, or __ABSTAIN__ if you cannot form a judgment. Return JSON with evidence (one brief sentence) and answer (an allowed label).'},
          {'role':'user','content':item['question']}],'temperature':.1,'top_p':.9,'max_tokens':1000,'seed':1234+100*int(aid.split('_')[-1])+t,
          'response_format':{'type':'json_schema','json_schema':{'name':'arc_evidence','strict':True,'schema':{'type':'object','properties':{'evidence':{'type':'string','maxLength':300},'answer':{'type':'string','enum':options+['__ABSTAIN__']}},'required':['evidence','answer'],'additionalProperties':False}}}}
        if strong:body['chat_template_kwargs']={'enable_thinking':False}
        signature=c.digest({'url':url,'body':body})
        if path.exists():r=c.load(path);assert r['request_hash']==signature;return r
        token=c.CTX.set({'question_id':item['question_id'],'split':split,'stage':'evidence_score','agent_id':aid,'round':t})
        try:
            value=await wire.post(url+'/chat/completions',body);record={**decode(value['choices'][0],options),'request_hash':signature};c.save(path,record);return record
        finally:c.CTX.reset(token)
    rows=[]
    try:
        for item in data[:limit]:
            if c.STOP or (c.ROOT/'STOP_REQUESTED').exists():c.save(output/'status.json',{'state':'stopped',**summary(rows,n)});return
            path=output/'questions'/(item['question_id']+'.json');source=folder/'results/sac/questions'/(item['question_id']+'.json')
            if path.exists():r=c.load(path);assert r['native_initial_sha256']==c.sha(source);rows.append(r);continue
            while not source.exists():
                native_status=folder/'results/sac/status.json'
                if native_status.exists() and c.load(native_status).get('state') in ['failed','stopped']:raise RuntimeError('Native SAC cannot provide more initial rows')
                if c.STOP or (c.ROOT/'STOP_REQUESTED').exists():return
                if not stream:raise RuntimeError('Missing native same-question bank')
                c.save(output/'status.json',{'state':'waiting_for_native_SAC_row','waiting_question':item['question_id'],**summary(rows,n)});await asyncio.sleep(10)
            initial=c.load(source)['initial'];first=wire.count
            results=await asyncio.gather(*(query(item,aid,t) for t in range(1,7) for aid in ids));trace=[results[i*6:(i+1)*6] for i in range(6)]
            variants={mode:evaluate(initial,trace,roles,item,mode) for mode in ['zero','raw','local_only_zero']}
            votes=[e['answer'] for step in trace for aid,e in zip(ids,step) if roles[aid]['role']=='strong' and e['answer'] in c.labels(item)];counts=Counter(votes)
            top=counts.most_common();selected=top[0][0] if top and (len(top)==1 or top[0][1]>top[1][1]) else '__ABSTAIN__'
            row={'status':'complete','question_id':item['question_id'],'gold':item['correct_answer'],'candidate_count':len(c.labels(item)),
              'native_initial_sha256':c.sha(source),'initial':initial,'trace':trace,'results':variants,
              'central_strong_vote':selected,'strong_vote_distribution':dict(counts),'http_calls':wire.count-first,
              'invalid_initial_answers':sum(c.normalize(initial[a]['answer']) not in c.labels(item) for a in ids)}
            c.save(path,row);rows.append(row);d=summary(rows,n);c.save(output/'summary.json',d);c.save(output/'status.json',{'state':'running',**d});print('evidence',split,len(rows),'/',n,flush=True)
        d=summary(rows,n);c.save(output/'summary.json',d);c.save(output/'status.json',{'state':'complete' if limit>=n else 'pilot_complete',**d})
    except Exception as e:c.save(output/'failure.json',{'error':repr(e)});c.save(output/'status.json',{'state':'failed',**summary(rows,n)});raise
    finally:await wire.close()

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--split',choices=['interface','test'],required=True);p.add_argument('--limit',type=int,default=100000);p.add_argument('--stream',action='store_true');a=p.parse_args()
    lock=c.run_dir(a.split)/'evidence.lock';lock.parent.mkdir(parents=True,exist_ok=True);fd=os.open(lock,os.O_CREAT|os.O_EXCL|os.O_WRONLY)
    try:os.write(fd,str(os.getpid()).encode());os.close(fd);asyncio.run(run(a.split,a.limit,a.stream))
    finally:lock.unlink()
