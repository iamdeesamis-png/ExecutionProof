import hashlib,hmac,json,re
from pathlib import Path
from .core import canonical,digest
ZERO="0"*64
SENSITIVE=re.compile(r"(?i)(password|secret|token|private.?key|credential|authorization|api.?key|email|phone|serial|device.?id|mac.?address|nonce)")
def redact(x):
 if isinstance(x,dict): return {str(k):("[REDACTED]" if SENSITIVE.search(str(k)) else redact(v)) for k,v in x.items()}
 if isinstance(x,list): return [redact(v) for v in x]
 if isinstance(x,str):
  x=re.sub(r"(?i)(token|password|secret|api[_-]?key)=\S+",r"\1=[REDACTED]",x)
  return re.sub(r"-----BEGIN [^-]+-----.*?-----END [^-]+-----","[REDACTED-CERTIFICATE]",x,flags=re.S)
 return x
class Audit:
 def __init__(self,path): self.path=Path(path)
 def verify(self):
  prev=ZERO; count=0; seen=set()
  if not self.path.exists(): return {"valid":True,"entries":0,"head":prev}
  for line in self.path.read_text().splitlines():
   count+=1; row=json.loads(line)
   if row.get("sequence")!=count or row.get("previous_entry_sha256")!=prev: raise ValueError("execution audit sequence/parent invalid")
   if row.get("event_sha256") in seen: raise ValueError("execution audit duplicate event")
   if not hmac.compare_digest(str(row.get("entry_sha256","")),hashlib.sha256((prev+canonical({k:v for k,v in row.items() if k!="entry_sha256"})).encode()).hexdigest()):
    raise ValueError("execution audit tampered")
   seen.add(row.get("event_sha256")); prev=row["entry_sha256"]
  return {"valid":True,"entries":count,"head":prev}
 def append(self,event):
  safe=redact(event); state=self.verify(); eh=digest(safe)
  if self.path.exists() and any(json.loads(x).get("event_sha256")==eh for x in self.path.read_text().splitlines()):
   raise ValueError("duplicate execution audit event")
  row={"sequence":state["entries"]+1,"previous_entry_sha256":state["head"],"event_sha256":eh,"event":safe}
  row["entry_sha256"]=hashlib.sha256((row["previous_entry_sha256"]+canonical(row)).encode()).hexdigest()
  self.path.parent.mkdir(parents=True,exist_ok=True)
  with self.path.open("a") as f: f.write(canonical(row)+"\n")
  return {"sequence":row["sequence"],"entry_sha256":row["entry_sha256"]}
class TokenDecisionLedger:
 """Hash-only synthetic decision replay ledger. It cannot redeem or execute anything."""
 def __init__(self,path): self.path=Path(path)
 def verify(self):
  prev=ZERO; count=0; seen=set()
  if not self.path.exists(): return {"valid":True,"entries":0,"head":prev,"ids":[]}
  ids=[]
  for line in self.path.read_text().splitlines():
   count+=1; row=json.loads(line); tid=row.get("token_id_sha256")
   if row.get("sequence")!=count or row.get("previous_entry_sha256")!=prev or not isinstance(tid,str) or tid in seen:
    raise ValueError("token decision ledger sequence/replay invalid")
   if not hmac.compare_digest(str(row.get("entry_sha256","")),hashlib.sha256((prev+canonical({k:v for k,v in row.items() if k!="entry_sha256"})).encode()).hexdigest()):
    raise ValueError("token decision ledger tampered")
   seen.add(tid); ids.append(tid); prev=row["entry_sha256"]
  return {"valid":True,"entries":count,"head":prev,"ids":ids}
 def record(self,token_decision):
  if token_decision.get("execution_capability_created") is not False or token_decision.get("consumable") is not False:
   raise ValueError("ledger accepts only non-bearer synthetic decision records")
  s=self.verify(); tid=token_decision["token_id_sha256"]
  if tid in s["ids"]: raise ValueError("synthetic token decision replay")
  row={"sequence":s["entries"]+1,"previous_entry_sha256":s["head"],"token_id_sha256":tid,
   "token_decision_sha256":token_decision["token_decision_sha256"]}
  row["entry_sha256"]=hashlib.sha256((row["previous_entry_sha256"]+canonical(row)).encode()).hexdigest()
  self.path.parent.mkdir(parents=True,exist_ok=True)
  with self.path.open("a") as f: f.write(canonical(row)+"\n")
  return {"recorded":True,"consumable":False,"entry_sha256":row["entry_sha256"]}
