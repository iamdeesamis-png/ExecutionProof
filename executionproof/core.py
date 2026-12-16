from __future__ import annotations
import hashlib,hmac,json,re
from datetime import datetime,timezone
from pathlib import Path

API_VERSION="1.0"
REQUEST_SCHEMA="ExecutionRequest/1"
BOUNDARY_SCHEMA="ExecutionBoundaryAttestation/1"
PROOF_SCHEMA="PreExecutionAuthorizationProof/1"
TOKEN_SCHEMA="SyntheticExecutionTokenDecision/1"
POST_SCHEMA="SyntheticPostExecutionRecord/1"
DECISION_SCHEMA="ExecutionControlDecision/1"
AUDIT_SCHEMA="ExecutionControlAudit/1"
HASH_RE=re.compile(r"^[0-9a-f]{64}$")
SCOPE_RE=re.compile(r"^[a-z][a-z0-9._:-]{0,127}$")
ZERO="0"*64
class ExecutionProofError(ValueError): pass
class RequestError(ExecutionProofError): pass
class EvidenceError(ExecutionProofError): pass
class AuthorizationError(ExecutionProofError): pass
class BoundaryError(ExecutionProofError): pass
class StopError(ExecutionProofError): pass
class ReplayError(ExecutionProofError): pass
class StaleEvidenceError(ExecutionProofError): pass

def canonical(v): return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)
def digest(v): return hashlib.sha256(canonical(v).encode()).hexdigest()
def file_digest(p):
 h=hashlib.sha256()
 with Path(p).open("rb") as f:
  for b in iter(lambda:f.read(1024*1024),b""): h.update(b)
 return h.hexdigest()
def now_utc(): return datetime.now(timezone.utc)
def parse_time(v):
 if not isinstance(v,str): raise ExecutionProofError("timestamp must be timezone-aware ISO-8601")
 try:
  d=datetime.fromisoformat(v.replace("Z","+00:00"))
  if d.tzinfo is None: raise ValueError()
  return d.astimezone(timezone.utc)
 except Exception as e: raise ExecutionProofError("invalid timezone-aware timestamp") from e
def iso(t=None): return (t or now_utc()).astimezone(timezone.utc).isoformat().replace("+00:00","Z")
def without(x,k): return {a:b for a,b in x.items() if a!=k}
def seal(x,k): y=dict(x); y[k]=digest(without(y,k)); return y
def verify_seal(x,k):
 return isinstance(x,dict) and isinstance(x.get(k),str) and hmac.compare_digest(x[k],digest(without(x,k)))
def make_request(action,target,parameters_sha256,scope,expires_at,policy_version,request_id="synthetic-request-1",issued_at="2026-12-16T10:00:00Z",mode="DRY_RUN"):
 x={"schema":REQUEST_SCHEMA,"request_id":request_id,"action":action,"target":target,
 "parameters_sha256":parameters_sha256,"scope":scope,"issued_at":issued_at,"expires_at":expires_at,
 "policy_version":policy_version,"mode":mode}
 return seal(x,"request_sha256")
def verify_request(r,now=None):
 fields={"schema","request_id","action","target","parameters_sha256","scope","issued_at","expires_at","policy_version","mode","request_sha256"}
 if not isinstance(r,dict) or set(r)!=fields or r.get("schema")!=REQUEST_SCHEMA: raise RequestError("execution request schema/fields invalid")
 for k in ("request_id","action","target"):
  if not isinstance(r[k],str) or not r[k].strip() or len(r[k])>256: raise RequestError(k+" invalid")
 if not HASH_RE.fullmatch(str(r["parameters_sha256"])): raise RequestError("parameters digest invalid")
 if not isinstance(r["scope"],list) or not r["scope"] or any(not isinstance(s,str) or not SCOPE_RE.fullmatch(s) for s in r["scope"]) or len(set(r["scope"]))!=len(r["scope"]):
  raise RequestError("scope must be a non-empty unique least-privilege scope list")
 if not isinstance(r["policy_version"],int) or isinstance(r["policy_version"],bool) or r["policy_version"]<1: raise RequestError("policy version invalid")
 if r["mode"]!="DRY_RUN": raise RequestError("only DRY_RUN / SIMULATION requests are accepted")
 start=parse_time(r["issued_at"]); end=parse_time(r["expires_at"]); current=now or now_utc()
 if end<=start or current<start or current>=end: raise RequestError("request expired or not yet valid")
 if not verify_seal(r,"request_sha256"): raise RequestError("request digest mismatch")
 return {"valid":True,"request_sha256":r["request_sha256"],"expires_at":r["expires_at"]}
def make_boundary(request_sha256,scope,issued_at="2026-12-16T10:01:00Z",expires_at="2026-12-16T10:10:00Z",isolation="SYNTHETIC_SANDBOX",dry_run=True):
 return seal({"schema":BOUNDARY_SCHEMA,"attestation_id":"synthetic-boundary-1","request_sha256":request_sha256,
 "scope":scope,"isolation":isolation,"sandbox_claim":"SYNTHETIC_ONLY_NOT_VERIFIED_ISOLATION",
 "least_privilege":True,"network_disabled":True,"filesystem_read_only":True,"dry_run":dry_run,
 "issued_at":issued_at,"expires_at":expires_at,"attestation_source":"SYNTHETIC_FIXTURE_ONLY"},"attestation_sha256")
def verify_boundary(a,request,now=None):
 fields={"schema","attestation_id","request_sha256","scope","isolation","sandbox_claim","least_privilege","network_disabled","filesystem_read_only","dry_run","issued_at","expires_at","attestation_source","attestation_sha256"}
 if not isinstance(a,dict) or set(a)!=fields or a.get("schema")!=BOUNDARY_SCHEMA: raise BoundaryError("boundary attestation schema/fields invalid")
 if a["request_sha256"]!=request["request_sha256"] or a["scope"]!=request["scope"]: raise BoundaryError("boundary request/scope binding mismatch")
 if a["isolation"]!="SYNTHETIC_SANDBOX" or a["sandbox_claim"]!="SYNTHETIC_ONLY_NOT_VERIFIED_ISOLATION" or a["attestation_source"]!="SYNTHETIC_FIXTURE_ONLY":
  raise BoundaryError("boundary isolation claim is not accepted evidence")
 if a["least_privilege"] is not True or a["network_disabled"] is not True or a["filesystem_read_only"] is not True or a["dry_run"] is not True:
  raise BoundaryError("boundary must be least-privilege, isolated, read-only and dry-run only")
 start=parse_time(a["issued_at"]); end=parse_time(a["expires_at"]); current=now or now_utc()
 if end<=start or current<start or current>=end or end>parse_time(request["expires_at"]):
  raise BoundaryError("boundary attestation expired or outside request window")
 if not verify_seal(a,"attestation_sha256"): raise BoundaryError("boundary attestation digest invalid")
 return {"valid":True,"attestation_sha256":a["attestation_sha256"],"synthetic_only":True}
def detect_stop(*records):
 matches=[]
 def walk(x,path="$"):
  if isinstance(x,dict):
   for k,v in x.items():
    key=str(k).lower()
    if key in ("stop","global_stop","stop_active","halt","halted","abort") and (v is True or isinstance(v,dict) and v.get("active") is True):
     matches.append(path+"."+str(k))
    walk(v,path+"."+str(k))
  elif isinstance(x,list):
   for i,v in enumerate(x): walk(v,path+"["+str(i)+"]")
 for x in records: walk(x)
 return {"active":bool(matches),"matches":matches}
def stop_clear_status(*records):
 values=[]
 def walk(x):
  if isinstance(x,dict):
   for k,v in x.items():
    if str(k).lower() in ("external_clear_attestation","stop_clear_attestation","external_stop_clear_attestation"): values.append(v)
    walk(v)
  elif isinstance(x,list):
   for v in x: walk(v)
 for r in records: walk(r)
 return {"verified":bool(values) and all(v in ("VERIFIED_CLEAR","SYNTHETIC_TEST_CLEAR") for v in values),"attestations":values}
def verify_preconditions(request,upstream,authority,boundary,stop_records,policy_pin,now=None):
 verify_request(request,now)
 stop=detect_stop(*stop_records)
 if stop["active"]: raise StopError("STOP active: "+", ".join(stop["matches"]))
 if not stop_clear_status(*stop_records)["verified"]: raise StopError("external STOP-clear attestation missing or unverified")
 required={"roundtable","pluginproof","policyproof","authorityproof"}
 if not isinstance(upstream,dict) or set(upstream)!=required: raise EvidenceError("all four upstream decisions required")
 for name,record in upstream.items():
  if not isinstance(record,dict) or record.get("decision")!="ALLOW": raise AuthorizationError(name+" verdict is not ALLOW")
  if not HASH_RE.fullmatch(str(record.get("decision_sha256",""))): raise EvidenceError(name+" decision digest missing")
  if record.get("fresh") is not True: raise StaleEvidenceError(name+" freshness not independently established")
 if not isinstance(policy_pin,dict) or policy_pin.get("version")!=request["policy_version"] or policy_pin.get("pinned") is not True:
  raise AuthorizationError("policy version is not pinned to request")
 chain=authority.get("authority_chain",{}) if isinstance(authority,dict) else {}
 if authority.get("decision")!="ALLOW" or chain.get("valid") is not True:
  raise AuthorizationError("AuthorityProof decision/receipt chain is not ALLOW and valid")
 if chain.get("mandatory_threshold")!="3/3" or chain.get("production_authenticated") is not True:
  raise AuthorizationError("AuthorityProof lacks independently authenticated 3/3 authority")
 if chain.get("roles")!=["muse_checkpoint","david_approval","execution_authorization"]:
  raise AuthorizationError("AuthorityProof mandatory role sequence incomplete")
 if authority.get("evidence") is None: raise EvidenceError("AuthorityProof evidence continuity absent")
 verify_boundary(boundary,request,now)
 return {"valid":True,"assurance":"SYNTHETIC_TEST_ONLY","stop_clear":True,
  "upstream":"4/4 ALLOW","authority":"3/3 authenticated","policy_version":request["policy_version"]}
def make_token_decision(request,proof,issued_at,expires_at):
 # This is a non-bearer test decision record only. No execution credential/capability is minted.
 start=parse_time(issued_at); end=parse_time(expires_at)
 if end<=start or end-start>__import__("datetime").timedelta(minutes=2): raise AuthorizationError("synthetic token decision must be short-lived (<=120s)")
 if proof.get("valid") is not True: raise AuthorizationError("pre-execution proof invalid")
 body={"schema":TOKEN_SCHEMA,"token_model":"NON_BEARER_SYNTHETIC_DECISION_RECORD_ONLY",
 "token_id_sha256":digest({"request":request["request_sha256"],"proof":proof,"issued_at":issued_at}),
 "request_sha256":request["request_sha256"],"proof_sha256":digest(proof),
 "issued_at":issued_at,"expires_at":expires_at,"single_use":True,"consumable":False,
 "execution_capability_created":False,"execution_permitted":False}
 return seal(body,"token_decision_sha256")
def verify_token_decision(t,request,proof,now=None,consumed_ids=None):
 fields={"schema","token_model","token_id_sha256","request_sha256","proof_sha256","issued_at","expires_at","single_use","consumable","execution_capability_created","execution_permitted","token_decision_sha256"}
 if not isinstance(t,dict) or set(t)!=fields or t.get("schema")!=TOKEN_SCHEMA: raise ReplayError("token decision schema invalid")
 if t["token_model"]!="NON_BEARER_SYNTHETIC_DECISION_RECORD_ONLY" or t["consumable"] is not False or t["execution_capability_created"] is not False or t["execution_permitted"] is not False:
  raise ReplayError("token model cannot carry executable authority")
 if t["request_sha256"]!=request["request_sha256"] or t["proof_sha256"]!=digest(proof) or not verify_seal(t,"token_decision_sha256"):
  raise EvidenceError("token decision evidence binding invalid")
 current=now or now_utc()
 if current<parse_time(t["issued_at"]) or current>=parse_time(t["expires_at"]): raise ReplayError("token decision expired")
 if t["token_id_sha256"] in set(consumed_ids or []): raise ReplayError("synthetic token decision replay")
 return {"valid":True,"token_id_sha256":t["token_id_sha256"],"consumable":False}
def recheck_boundary(snapshot_before,snapshot_at_boundary,request,boundary,now=None):
 if snapshot_before!=snapshot_at_boundary: raise StaleEvidenceError("TOCTOU: upstream evidence changed at boundary")
 verify_request(request,now); verify_boundary(boundary,request,now)
 return {"fresh":True,"same_snapshot":True,"execution_still_disabled":True}
def make_post_record(request,token_decision,verification,observed_at):
 # Synthetic postcondition record only; no action is performed.
 x={"schema":POST_SCHEMA,"record_id":"synthetic-post-"+digest({"request":request["request_sha256"],"at":observed_at})[:16],
 "request_sha256":request["request_sha256"],"token_decision_sha256":token_decision.get("token_decision_sha256"),
 "observed_at":observed_at,"mode":"SIMULATED_ONLY","action_performed":False,
 "verification":verification,"execution_capability_created":False,"execution_permitted":False}
 return seal(x,"post_record_sha256")
def evaluate(request,upstream,authority,boundary,stop_records,policy_pin,now=None,snapshot_before=None,snapshot_at_boundary=None):
 reasons=[]; checks={"request":False,"upstream":False,"authority":False,"stop_clear":False,"boundary":False,"freshness":False,"policy_pin":False}
 proof={"valid":False}
 try: checks["request"]=bool(verify_request(request,now))
 except ExecutionProofError as e: reasons.append(type(e).__name__+": "+str(e))
 checks["policy_pin"]=bool(isinstance(policy_pin,dict) and policy_pin.get("pinned") is True and policy_pin.get("version")==request.get("policy_version"))
 if not checks["policy_pin"]: reasons.append("AuthorizationError: policy version is not pinned to request")
 stop=detect_stop(*stop_records); clear=stop_clear_status(*stop_records)
 checks["stop_clear"]=not stop["active"] and clear["verified"]
 if stop["active"]: reasons.append("StopError: STOP active: "+", ".join(stop["matches"]))
 elif not clear["verified"]: reasons.append("StopError: external STOP-clear attestation missing or unverified")
 required=("roundtable","pluginproof","policyproof","authorityproof")
 checks["upstream"]=isinstance(upstream,dict) and all(isinstance(upstream.get(k),dict) and upstream[k].get("decision")=="ALLOW" and upstream[k].get("fresh") is True and HASH_RE.fullmatch(str(upstream[k].get("decision_sha256",""))) for k in required)
 if not checks["upstream"]:
  for k in required:
   rec=upstream.get(k,{}) if isinstance(upstream,dict) else {}
   if rec.get("decision")!="ALLOW": reasons.append("AuthorizationError: "+k+" verdict is not ALLOW")
   elif rec.get("fresh") is not True: reasons.append("StaleEvidenceError: "+k+" freshness not established")
 chain=authority.get("authority_chain",{}) if isinstance(authority,dict) else {}
 checks["authority"]=authority.get("decision")=="ALLOW" and chain.get("valid") is True and chain.get("production_authenticated") is True and chain.get("mandatory_threshold")=="3/3" and chain.get("roles")==["muse_checkpoint","david_approval","execution_authorization"]
 if not checks["authority"]: reasons.append("AuthorizationError: AuthorityProof 3/3 independently authenticated receipts unavailable")
 try: checks["boundary"]=bool(verify_boundary(boundary,request,now))
 except ExecutionProofError as e: reasons.append(type(e).__name__+": "+str(e))
 checks["freshness"]=snapshot_before is not None and snapshot_at_boundary is not None and snapshot_before==snapshot_at_boundary
 if not checks["freshness"]: reasons.append("StaleEvidenceError: evidence snapshot not revalidated at execution boundary")
 if all(checks.values()):
  try: proof=verify_preconditions(request,upstream,authority,boundary,stop_records,policy_pin,now)
  except ExecutionProofError as e: reasons.append(type(e).__name__+": "+str(e))
 decision="ALLOW" if not reasons and all(checks.values()) else "BLOCK"
 token=None
 if decision=="ALLOW":
  token=make_token_decision(request,proof,iso(now),iso((now or now_utc()).replace(microsecond=0)+__import__("datetime").timedelta(seconds=60)))
 result={"schema":DECISION_SCHEMA,"api_version":API_VERSION,"created_at":iso(now),
 "request_sha256":request.get("request_sha256"),"decision":decision,"checks":checks,"reasons":reasons,
 "pre_execution_proof":proof if proof.get("valid") else {"valid":False},"token_decision":token,
 "execution_capability_created":False,"execution_permitted":False,"release_authorized":False,
 "release_executed":False,"mode":"VERIFIER_ONLY_NO_EXECUTION"}
 result["decision_sha256"]=digest(result)
 return result
def verify_decision(d):
 if not isinstance(d,dict) or d.get("schema")!=DECISION_SCHEMA or d.get("decision") not in ("ALLOW","BLOCK"): return False
 if d.get("execution_capability_created") is not False or d.get("execution_permitted") is not False or d.get("release_authorized") is not False or d.get("release_executed") is not False: return False
 return hmac.compare_digest(str(d.get("decision_sha256","")),digest(without(d,"decision_sha256")))
