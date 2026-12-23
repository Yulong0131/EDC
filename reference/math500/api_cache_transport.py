"""Isolated checkpoint transport and exact numeric-score memoization."""
import asyncio,copy,json,math,shutil,time
from collections import Counter
from pathlib import Path


def load(path):return json.loads(Path(path).read_text(encoding='utf-8'))


def save(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    temporary=path.with_suffix(path.suffix+'.tmp')
    temporary.write_text(json.dumps(value,ensure_ascii=False,indent=2),encoding='utf-8')
    temporary.replace(path)


def score_valid(raw,props):
    try:
        choice=raw['choices'][0];value=json.loads(choice['message']['content'])['score']
        assert choice['finish_reason']=='stop' and type(value) in (int,float) and math.isfinite(value)
        assert value in props['score']['enum'] if 'enum' in props['score'] else 0<=value<=1
        return True,value
    except (ValueError,KeyError,TypeError,AssertionError):
        return False,0 if 'enum' in props['score'] else .5


class CachedWire:
    ROOT=None
    SOURCE=None
    CONTEXT=None
    DIGEST=None

    def __init__(self,out,concurrency=8):
        self.out=Path(out);self.sem=asyncio.Semaphore(concurrency);self.session=None
        self.calls=0;self.reuses=0;self.seq=Counter();self.resource_failure=None;self.locks={}
        self.stats_path=self.ROOT/'runtime/transport_stats.json'
        self.stats=Counter(load(self.stats_path)) if self.stats_path.exists() else Counter()

    def check_resources(self):
        available=shutil.disk_usage(self.ROOT).free
        if available<3*1024**3:
            self.resource_failure={'reason':'disk below3GiB reserve','free_bytes':available}
            save(self.ROOT/'runtime/resource_failure.json',self.resource_failure)
            raise RuntimeError('Disk reserve reached; do not delete old data')

    def event(self,kind,details):
        self.stats[kind]+=1;save(self.stats_path,self.stats)
        # One event loop and one campaign lock serialize these short appends.
        p=self.ROOT/'runtime/transport_events.jsonl';p.parent.mkdir(exist_ok=True)
        with p.open('a',encoding='utf-8') as handle:
            handle.write(json.dumps({'at':time.time(),'kind':kind,**details},ensure_ascii=False)+'\n')

    async def call(self,aid,url,body,headers=None,timeout=7200):
        context=dict(self.CONTEXT.get());method,qid,stage=context['method'],context['question_id'],context['stage']
        key=(method,qid,aid,stage);self.seq[key]+=1;number=self.seq[key]
        signature=self.DIGEST({'url':url,'body':body})
        logical={'context':context,'agent_id':aid,'ordinal':number,'request_hash':signature}
        props=body.get('response_format',{}).get('json_schema',{}).get('schema',{}).get('properties',{})
        if not props and url=='https://api.deepseek.com/chat/completions':
            props=context.get('output_json_schema',{}).get('properties',{})
        eligible=method in ['sac','bpd'] and 'deepseek' in body['model'] and 'score' in props
        if stage=='initial' and method in ['sac','pcp']:
            relative=Path('http/shared_initial')/qid/f'{aid}_{signature}.json'
            lock_key=('shared_initial',qid,aid,signature)
        else:
            relative=Path('http')/method/qid/f'{aid}_{stage}_{number:04d}_{signature}.json'
            lock_key=('checkpoint',method,qid,aid,stage,number,signature)
        if eligible:
            lock_key=('score',method,qid,aid,signature)
            cache=self.out/'score_cache'/method/qid/f'{aid}_{signature}.json'
            async with self.locks.setdefault(lock_key,asyncio.Lock()):
                if cache.exists():
                    entry=load(cache);assert entry['request_hash']==signature
                    self.reuses+=1;self.event('score_cache_hits',logical)
                    alias=self.out/'score_aliases'/method/qid/f'{aid}_{stage}_{number:04d}.json'
                    save(alias,{**logical,'origin':'score_cache_hit','source_cache':str(cache.relative_to(self.out)),
                                'response_id':entry['response']['id'],'new_model_call':False})
                    return copy.deepcopy(entry['response'])
                record=await self.response(aid,url,body,context,signature,relative,number,headers)
                valid,value=score_valid(record['response'],props)
                save(cache,{**record,'score_valid':valid,'effective_score':value,
                            'cache_policy':'first logical result, including existing invalid-output fallback'})
                self.event('unique_score_entries',{**logical,'score_valid':valid,'effective_score':value})
                return copy.deepcopy(record['response'])
        # Preserve exact shared-initial semantics and coalesce in-flight requests.
        async with self.locks.setdefault(lock_key,asyncio.Lock()):
            record=await self.response(aid,url,body,context,signature,relative,number,headers)
            return copy.deepcopy(record['response'])

    async def response(self,aid,url,body,context,signature,relative,number,headers):
        self.check_resources();path=self.out/relative
        if path.exists():
            row=load(path);assert row['request_hash']==signature
            self.reuses+=1;self.event('own_checkpoint_reads',{'path':str(relative),'request_hash':signature})
            return row
        method,qid,stage=context['method'],context['question_id'],context['stage']
        if stage=='initial' and method in ['sac','pcp']:
            source=self.SOURCE/'runs/main500/http/shared_initial'/qid/f'{aid}_{signature}.json'
        else:
            source=self.SOURCE/'runs/main500/http'/method/qid/f'{aid}_{stage}_{number:04d}.json'
        if source.exists():
            old=load(source)
            if old['request_hash']==signature:
                row={'origin':'source_checkpoint','source_file':str(source),
                     'source_context':old['context'],'source_created_at':old.get('at'),
                     'context':context,'agent_id':aid,'request_hash':signature,
                     'request':{'url':url,'body':body},'response':old['response'],
                     'new_model_call':False,'source_HTTP_seconds':old.get('seconds')}
                save(path,row);self.reuses+=1
                self.event('source_checkpoint_reads',{'source_file':str(source),'request_hash':signature})
                return row
        row=await self.fetch(aid,url,body,context,signature,headers)
        save(path,row);return row

    async def fetch(self,aid,url,body,context,signature,headers):
        import aiohttp
        assert url in ['http://127.0.0.1:18202/v1/chat/completions','http://127.0.0.1:18201/v1/chat/completions']
        if self.session is None:self.session=aiohttp.ClientSession(trust_env=False)
        async with self.sem:
            for attempt in range(1,4):
                self.check_resources();ledger_path=self.ROOT/'runtime/http_budget.json'
                n=load(ledger_path)['attempts'] if ledger_path.exists() else 0
                if n>=650000:raise RuntimeError('New-version HTTP attempt guard reached')
                save(ledger_path,{'attempts':n+1,'cap':650000})
                self.calls+=1;self.event('new_HTTP_attempts',{'context':context,'agent_id':aid,'request_hash':signature})
                start=time.monotonic()
                try:
                    async with self.session.post(url,json=body,headers=headers or {'Content-Type':'application/json'},
                              timeout=aiohttp.ClientTimeout(total=7200)) as response:
                        text=await response.text()
                        if response.status!=200:raise RuntimeError(f'HTTP{response.status}: '+text[:180])
                        raw=json.loads(text)
                    assert raw.get('id') and raw.get('choices')
                    self.event('new_HTTP_successes',{'context':context,'agent_id':aid,'response_id':raw['id']})
                    return {'origin':'genuine_new_local_HTTP','new_model_call':True,'paid_API':False,
                            'at':time.strftime('%Y-%m-%dT%H:%M:%S%z'),'context':context,'agent_id':aid,
                            'request_hash':signature,'request':{'url':url,'body':body},
                            'response':raw,'seconds':time.monotonic()-start}
                except Exception as exc:
                    save(self.out/'errors'/f'{time.time_ns()}.json',{'context':context,'agent_id':aid,
                         'attempt':attempt,'request_hash':signature,'error':repr(exc)})
                    if attempt==3:raise
                    await asyncio.sleep(attempt)

    async def close(self):
        if self.session:await self.session.close()
