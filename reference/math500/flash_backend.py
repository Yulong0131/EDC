"""Paid backend. Requires explicit budget and an in-memory key. No key logging."""
import asyncio,copy,json,time
from pathlib import Path
from budget_guard import BudgetGuard,PilotAbort


def prepare_flash(original):
    body=copy.deepcopy(original)
    schema=body['response_format']['json_schema']['schema']
    messages=body['messages']
    if len(messages)==2 and messages[0]['role']=='system' and messages[1]['role']=='user':
        content=messages[0]['content']+'\n\nProblem:\n'+messages[1]['content']
        messages=[{'role':'user','content':content}]
    messages[-1]['content']+='\n\nFor this API transport, return one JSON object satisfying the following schema. This schema defines the output format, not the mathematical answer:\n'+json.dumps(schema,ensure_ascii=False)
    prepared={'model':'deepseek-flash','messages':messages,'max_tokens':8192,
              'thinking':{'type':'enabled'},'reasoning_effort':'high','top_p':.95,
              'response_format':{'type':'json_object'},'stream':False}
    # No seed or temperature: not declared/effective in the official thinking API.
    return prepared,schema


class FlashBackend:
    URL='https://api.deepseek.com/chat/completions'
    def __init__(self,key,root,limit_cny):
        if not key:raise PilotAbort('Missing API key')
        self._key=key;self.root=Path(root);self.guard=BudgetGuard(self.root/'api_budget.json',limit_cny)
        self.session=None;self.attempts=0

    async def call(self,body,context,on_attempt=None):
        import aiohttp
        # Text only; no billable tools, uploads or web search. Large input reserve
        # covers role/schema overhead, charged at the highest published rate.
        assert body['model']=='deepseek-flash' and 'tools' not in body
        size=len(json.dumps(body,ensure_ascii=False).encode())
        input_upper=max(65536,size*4+4096)
        if input_upper+body['max_tokens']>1048576:raise PilotAbort('Conservative context bound exceeded')
        if self.session is None:self.session=aiohttp.ClientSession(trust_env=False)
        started=time.monotonic()
        for attempt in range(3):
            ticket=await self.guard.reserve(input_upper,body['max_tokens'])
            self.attempts+=1
            if on_attempt:on_attempt()
            try:
                async with self.session.post(self.URL,json=body,
                    headers={'Authorization':'Bearer '+self._key,'Content-Type':'application/json'},
                    timeout=aiohttp.ClientTimeout(total=1200),allow_redirects=False) as response:
                    if response.status!=200:
                        status=response.status
                        retry=status in [429,500,502,503,504,520,521,522,523,524] and attempt<2
                        await self.guard.uncertain(ticket,'HTTP_'+str(status)+'_requires_review',stop=not retry)
                        if retry:
                            await asyncio.sleep(2**(attempt+1));continue
                        raise PilotAbort('API HTTP status '+str(status)+'; response body not logged')
                    raw=json.loads(await response.text())
                assert raw.get('id') and raw.get('choices')
                receipt=await self.guard.settle(ticket,raw.get('usage') or {})
                return raw,receipt,time.monotonic()-started
            except PilotAbort:raise
            except (aiohttp.ClientError,asyncio.TimeoutError):
                retry=attempt<2
                await self.guard.uncertain(ticket,'transient_network_error_requires_review',stop=not retry)
                if retry:
                    await asyncio.sleep(2**(attempt+1));continue
                raise PilotAbort('API transient network attempts exhausted') from None
            except BaseException as exc:
                await self.guard.uncertain(ticket,'network_or_response_error_requires_review')
                raise PilotAbort('API transport stopped: '+type(exc).__name__) from None

    async def close(self):
        if self.session:await self.session.close()
        self._key=None
        self.guard.close()
