"""Cumulative CNY cap with SQLite receipts and integer nano-CNY accounting."""
import asyncio,hashlib,json,sqlite3,time,uuid
from decimal import Decimal,ROUND_CEILING
from pathlib import Path
SCALE=1000000000
class PilotAbort(BaseException):pass

def decimal(value):
    d=Decimal(str(value))
    if not d.is_finite() or d<0:raise ValueError('Invalid monetary value')
    return d

def nanos(value):return int((decimal(value)*SCALE).to_integral_value(rounding=ROUND_CEILING))
def money(value):return str(Decimal(value)/SCALE)

class BudgetGuard:
    def __init__(self,path,limit,input_price='2',output_price='8'):
        self.path=Path(path);self.path.parent.mkdir(parents=True,exist_ok=True)
        self.limit=decimal(limit) if limit is not None else None
        self.input_price=decimal(input_price);self.output_price=decimal(output_price)
        self.condition=asyncio.Condition();self.db_path=self.path.with_suffix('.sqlite')
        if self.path.exists() and not self.db_path.exists():
            raise PilotAbort('Budget summary exists without its database; refuse a fresh zero balance')
        self.db=sqlite3.connect(self.db_path)
        self.db.execute('PRAGMA journal_mode=WAL');self.db.execute('PRAGMA synchronous=FULL')
        self.db.executescript('''CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY,status TEXT NOT NULL,
        reserved_nanos INTEGER NOT NULL,input_upper INTEGER NOT NULL,max_output INTEGER NOT NULL,
        assessed_nanos INTEGER NOT NULL DEFAULT 0,usage_json TEXT,reason TEXT,created REAL NOT NULL,finished REAL);''')
        if self.get('initialized') is None:
            prior_path=self.path.parent/'previous_budget.json'
            prior=json.loads(prior_path.read_text()) if prior_path.exists() else None
            if prior:
                assert prior['currency']=='CNY' and not prior['pending']
                assert prior['stop_reason'] is None,'Unresolved prefix stop requires review'
                assert decimal(prior['limit'])==self.limit
                assert decimal(prior['price_input_per_million'])==self.input_price
                assert decimal(prior['price_output_per_million'])==self.output_price
            opening=nanos(prior['assessed_upper_charge']) if prior else 0
            with self.db:
                for k,v in {'initialized':'1','limit':str(self.limit),'input_price':str(self.input_price),
                    'output_price':str(self.output_price),'opening_nanos':opening,'assessed_nanos':opening,
                    'prior_attempts':len(prior['receipts']) if prior else 0,'stop_reason':'',
                    'prefix_sha256':hashlib.sha256(prior_path.read_bytes()).hexdigest() if prior else ''}.items():self.put(k,v)
        assert self.get('limit')==str(self.limit)
        assert decimal(self.get('input_price'))==self.input_price and decimal(self.get('output_price'))==self.output_price
        pending=self.db.execute("SELECT id,reserved_nanos FROM requests WHERE status='pending'").fetchall()
        if pending:
            # The launcher's exclusive process lock excludes a second live worker.
            with self.db:
                self.put('assessed_nanos',int(self.get('assessed_nanos'))+sum(r[1] for r in pending))
                self.db.execute("UPDATE requests SET status='unknown',assessed_nanos=reserved_nanos,reason='interrupted',finished=? WHERE status='pending'",(time.time(),))
                self.put('stop_reason','interrupted_unsettled_requests_require_review')
        self.save()
    def get(self,key):
        row=self.db.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone();return row[0] if row else None
    def put(self,key,value):self.db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',(key,str(value)))
    def save(self):
        pending=self.db.execute("SELECT id,reserved_nanos,input_upper,max_output FROM requests WHERE status='pending'").fetchall()
        count=self.db.execute('SELECT COUNT(*) FROM requests').fetchone()[0]
        self.state={'currency':'CNY','limit':str(self.limit) if self.limit is not None else None,
            'assessed_upper_charge':money(int(self.get('assessed_nanos'))),
            'opening_charge_from_three_question_prefix':money(int(self.get('opening_nanos'))),
            'prior_attempts':int(self.get('prior_attempts')),'new_attempts':count,
            'cumulative_attempts':int(self.get('prior_attempts'))+count,
            'pending':{r[0]:{'amount':money(r[1]),'input_upper':r[2],'max_output':r[3]} for r in pending},
            'stop_reason':self.get('stop_reason') or None,'price_input_per_million':str(self.input_price),
            'price_output_per_million':str(self.output_price),'prefix_ledger_sha256':self.get('prefix_sha256'),
            'receipt_database':str(self.db_path),'not_an_actual_invoice':True,
            'pricing':'published peak prices; input cache miss; completion includes reasoning once'}
        tmp=self.path.with_suffix('.tmp');tmp.write_text(json.dumps(self.state,indent=2));tmp.replace(self.path)
    def cost(self,prompt,completion):return (Decimal(prompt)*self.input_price+Decimal(completion)*self.output_price)/Decimal(1000000)
    async def reserve(self,input_upper,max_output):
        assert type(input_upper) is int and type(max_output) is int and input_upper>=0 and max_output>=0
        async with self.condition:
            if self.limit is None or self.limit<=0:raise PilotAbort('No positive trial budget authorized')
            quote=nanos(self.cost(input_upper,max_output))
            while True:
                if self.state['stop_reason']:raise PilotAbort(self.state['stop_reason'])
                used=int(self.get('assessed_nanos'))
                held=self.db.execute("SELECT COALESCE(SUM(reserved_nanos),0) FROM requests WHERE status='pending'").fetchone()[0]
                if used+held+quote<=nanos(self.limit):break
                if not held:
                    with self.db:self.put('stop_reason','budget_limit_reached')
                    self.save();raise PilotAbort('Budget limit reached; partial results retained')
                await self.condition.wait()
            key=uuid.uuid4().hex
            with self.db:self.db.execute('INSERT INTO requests(id,status,reserved_nanos,input_upper,max_output,created) VALUES (?,?,?,?,?,?)',(key,'pending',quote,input_upper,max_output,time.time()))
            self.save();return key
    async def settle(self,key,usage):
        async with self.condition:
            reserved=self.db.execute("SELECT reserved_nanos,input_upper,max_output FROM requests WHERE id=? AND status='pending'",(key,)).fetchone()
            assert reserved is not None
            try:
                prompt=usage['prompt_tokens'];completion=usage['completion_tokens']
                assert type(prompt) is int and type(completion) is int and prompt>=0 and completion>=0
                charge=nanos(self.cost(prompt,completion));invalid=prompt>reserved[1] or completion>reserved[2]
            except (AssertionError,KeyError,TypeError):charge=reserved[0];invalid=True
            with self.db:
                if invalid:self.put('stop_reason','unknown_or_out_of_bound_usage_requires_review')
                self.put('assessed_nanos',int(self.get('assessed_nanos'))+charge)
                self.db.execute("UPDATE requests SET status='settled',assessed_nanos=?,usage_json=?,finished=? WHERE id=?",(charge,json.dumps(usage),time.time(),key))
            receipt={'assessed_upper_charge':money(charge),'usage':usage,'not_an_actual_invoice':True,'usage_within_reservation':not invalid}
            self.save();self.condition.notify_all();return receipt
    async def uncertain(self,key,reason,stop=True):
        async with self.condition:
            reserved=self.db.execute("SELECT reserved_nanos FROM requests WHERE id=? AND status='pending'",(key,)).fetchone()
            with self.db:
                if reserved:
                    self.put('assessed_nanos',int(self.get('assessed_nanos'))+reserved[0])
                    self.db.execute("UPDATE requests SET status='unknown',assessed_nanos=reserved_nanos,reason=?,finished=? WHERE id=?",(reason,time.time(),key))
                if stop:self.put('stop_reason',reason)
            self.save();self.condition.notify_all()
    def close(self):self.db.close()
