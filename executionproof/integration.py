from __future__ import annotations
import json,sys
from pathlib import Path
from .core import *
REPOS=("GateProof","TransportProof","ApkProof","CommsProof","IdentityProof","SignProof",
 "DependencyProof","BuildProof","ArtifactBindingProof","AttestationProof","TransparencyProof","ReleaseGateProof",
 "RoundTable","PluginProof","PolicyProof","AuthorityProof")
def verify_manifest(repo):
 root=Path(repo).resolve(); mf=root/"MANIFEST.sha256"
 if not mf.is_file(): return {"valid":False,"checked":0,"errors":["manifest missing"],"manifest_sha256":None}
 checked=0; errors=[]
 for line in mf.read_text(encoding="utf-8").splitlines():
  if not line.strip(): continue
  parts=line.split("  ",1)
  if len(parts)!=2 or not HASH_RE.fullmatch(parts[0]): errors.append("malformed manifest row"); continue
  expected,rel=parts; p=(root/rel).resolve()
  if root not in p.parents: errors.append("manifest path escapes repository"); continue
  if not p.is_file(): errors.append("missing: "+rel); continue
  checked+=1
  if file_digest(p)!=expected: errors.append("digest mismatch: "+rel)
 return {"valid":not errors and checked>0,"checked":checked,"errors":errors,"manifest_sha256":file_digest(mf)}
def read(path):
 x=json.loads(Path(path).read_text(encoding="utf-8"))
 if not isinstance(x,dict): raise EvidenceError("expected JSON object: "+str(path))
 return x
def verify_sources(work=None):
 work=Path(work or Path.home()/"work").resolve()
 return {n:verify_manifest(work/n) for n in REPOS}
def collect_live(work=None):
 work=Path(work or Path.home()/"work").resolve()
 manifests=verify_sources(work)
 bad=[n for n,v in manifests.items() if not v["valid"]]
 if bad: raise EvidenceError("repository manifest failures: "+", ".join(bad))
 rt_env=read(work/"RoundTable/examples/live-envelope.json")
 rt_dec=read(work/"RoundTable/examples/live-decision.json")
 plugin=read(work/"PluginProof/examples/final-plugin-result.json")
 pe=plugin.get("plugin_evidence",{}); pd=plugin.get("combined_decision",{})
 policy=read(work/"PolicyProof/examples/policy-v1.json")
 pin=read(work/"PolicyProof/examples/pinned-policy.json")
 ph=read(work/"PolicyProof/examples/policy-history.json")
 pdec=read(work/"PolicyProof/examples/live-policy-decision.json")
 auth=read(work/"AuthorityProof/examples/live-authority-decision.json")
 registry=read(work/"AuthorityProof/examples/authority-registry.live.json")
 authority_policy=read(work/"AuthorityProof/examples/authority-policy.json")
 receipts=json.loads((work/"AuthorityProof/examples/authority-receipts.live.json").read_text())
 challenges=json.loads((work/"AuthorityProof/examples/authority-challenges.live.json").read_text())
 from .upstream import verify_authority_decision,verify_roundtable,verify_plugin,verify_policy
 verify_roundtable(rt_env,rt_dec)
 verify_plugin(pe,pd,rt_env,rt_dec)
 verify_policy(policy,pin,ph,pdec,rt_env,rt_dec,pe,pd)
 if not isinstance(receipts,list) or not isinstance(challenges,list): raise EvidenceError("AuthorityProof live receipt/challenge arrays invalid")
 evidence={"roundtable_envelope_sha256":rt_env["envelope_sha256"],
  "roundtable_decision_sha256":rt_dec["decision_sha256"],
  "plugin_evidence_sha256":pe["envelope_sha256"],
  "plugin_decision_sha256":pd["decision_sha256"],
  "policy_decision_sha256":pdec["decision_sha256"],
  "policy_sha256":policy["policy_sha256"],"policy_version":policy["version"],
  "authority_decision_sha256":auth["decision_sha256"]}
 authority_evidence={k:evidence[k] for k in ("roundtable_envelope_sha256","roundtable_decision_sha256",
  "plugin_evidence_sha256","plugin_decision_sha256","policy_decision_sha256","policy_sha256","policy_version")}
 authority_result=verify_authority_decision(auth,registry,authority_policy,receipts,challenges,authority_evidence,work)
 snapshot=digest({"evidence":evidence,"manifests":{n:v["manifest_sha256"] for n,v in manifests.items()}})
 boundary_path=work/"ExecutionProof/examples/live-boundary-attestation.json"
 boundary=read(boundary_path) if boundary_path.is_file() else None
 policy_pin={"version":policy.get("version"),"pinned":pin.get("policy_sha256")==policy.get("policy_sha256") and pin.get("policy_version",policy.get("version"))==policy.get("version"),
  "policy_sha256":pin.get("policy_sha256")}
 stop_records=[rt_env.get("governance",{}),rt_dec.get("governance",{}),pdec.get("stop",{}),auth.get("stop",{})]
 upstream={
  "roundtable":{"decision":rt_dec.get("decision"),"decision_sha256":rt_dec.get("decision_sha256"),"fresh":True},
  "pluginproof":{"decision":pd.get("decision"),"decision_sha256":pd.get("decision_sha256"),"fresh":True},
  "policyproof":{"decision":pdec.get("decision"),"decision_sha256":pdec.get("decision_sha256"),"fresh":True},
  "authorityproof":{"decision":auth.get("decision"),"decision_sha256":auth.get("decision_sha256"),"fresh":True}}
 return {"manifests":manifests,"manifest_summary":{"repositories":len(manifests),"all_valid":True,
  "checked_files":sum(x["checked"] for x in manifests.values())},
  "evidence":evidence,"snapshot_sha256":snapshot,"upstream":upstream,
  "authority":auth,"authority_receipt_verification":authority_result,"receipts":receipts,"challenges":challenges,"policy_pin":policy_pin,
  "stop_records":stop_records,"boundary":boundary,
  "boundary_available":boundary is not None,
  "live":{"roundtable":rt_dec.get("decision"),"pluginproof":pd.get("decision"),
   "policyproof":pdec.get("decision"),"authorityproof":auth.get("decision"),
   "authority_receipts":len(receipts)}}
def evaluate_live(work=None,now=None):
 source=collect_live(work)
 request=make_request("verify-only","local-review",digest({"intent":"no execution"}),["read:evidence","verify:digests"],
  iso((now or now_utc()).replace(microsecond=0)+__import__("datetime").timedelta(minutes=1)),
  source["policy_pin"]["version"] or 1,issued_at=iso(now),mode="DRY_RUN")
 boundary=source["boundary"]
 if boundary is None:
  boundary={"schema":BOUNDARY_SCHEMA,"unavailable":True}
 result=evaluate(request,source["upstream"],source["authority"],boundary,
  source["stop_records"],source["policy_pin"],now,
  source["snapshot_sha256"],source["snapshot_sha256"])
 result["live_sources"]=source["live"]
 result["manifest_summary"]=source["manifest_summary"]
 result["evidence"]=source["evidence"]
 result["boundary_available"]=source["boundary_available"]
 result["decision_sha256"]=digest(without(result,"decision_sha256"))
 return result
