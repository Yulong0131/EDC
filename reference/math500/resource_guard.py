"""Storage stop conditions only; no mathematical or model policy changes."""
import shutil,time
from pathlib import Path
from study_common import Wire as BaseWire,ROOT,save,stamp

MIN_FREE_BYTES=3*1024**3

class Wire(BaseWire):
 def __init__(self,*args,**kwargs):super().__init__(*args,**kwargs);self.resource_failure=None
 def check_resources(self):
  free=shutil.disk_usage(ROOT).free
  if free<MIN_FREE_BYTES:
   event={'at':stamp(),'reason':'free disk below reserved3GiB; stop, do not delete records','free_bytes':free,'minimum_free_bytes':MIN_FREE_BYTES}
   self.resource_failure=event;save(ROOT/'runtime/resource_stops'/f'{time.time_ns()}.json',event)
   raise RuntimeError(f'Disk reserve reached: {free} bytes available; experiment stopped')
  return free
 async def call(self,*args,**kwargs):
  self.check_resources()
  return await super().call(*args,**kwargs)

def expansion_check(folder,completed,total):
 """Conservative observed bytes per pilot item; rejects expansion, never deletes."""
 files=[p for p in Path(folder).rglob('*') if p.is_file()]
 used=sum(p.stat().st_size for p in files)
 per_item=used/max(completed,1)
 remaining=int(per_item*(total-completed)*1.5)
 free=shutil.disk_usage(ROOT).free
 value={'at':stamp(),'completed':completed,'target':total,'observed_run_bytes':used,'file_count':len(files),'free_bytes':free,'estimated_remaining_bytes_with50pct_margin':remaining,'reserve_bytes':MIN_FREE_BYTES,'passed':free>=remaining+MIN_FREE_BYTES,'method':'observed complete pilot bytes per item; extra50pct is a storage estimate, not an accuracy rule'}
 save(ROOT/'runtime/expansion_storage_check.json',value)
 if not value['passed']:raise RuntimeError('Storage projection does not fit remaining data plus3GiB reserve; full500 not started')
 return value
