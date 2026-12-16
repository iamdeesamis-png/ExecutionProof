from __future__ import annotations
import hmac,sys
from pathlib import Path
from .core import *
def add(work):
 for n in ("RoundTable","PluginProof","PolicyProof","AuthorityProof"):
  p=str(Path(work)/n)
  if p not in sys.path: sys.path.insert(0,p)
def verify_roundtable(env,dec):
 add(Path.home()/"work")
 from roundtable.core import verify_envelope,verify_decision
 if not verify_envelope(env) or not verify_decision(dec): raise EvidenceError("RoundTable signature/evidence verifier rejected input")
 if dec.get("envelope_sha256")!=env.get("envelope_sha256"): raise EvidenceError("RoundTable decision/envelope mismatch")
def verify_plugin(pe,pd,rt_env,rt_dec):
 add(Path.home()/"work")
 from pluginproof.core import verify_plugin_evidence,verify_plugin_decision
 if not verify_plugin_evidence(pe,rt_env,rt_dec) or not verify_plugin_decision(pd): raise EvidenceError("PluginProof verifier rejected evidence/decision")
 if pd.get("base_decision_sha256")!=rt_dec.get("decision_sha256"): raise EvidenceError("PluginProof is not bound to RoundTable")
def verify_policy(policy,pin,history,pdec,rt_env,rt_dec,pe,pd):
 add(Path.home()/"work")
 from policyproof.core import verify_policy as vp,verify_history,verify_decision
 vp(policy,history,pin.get("policy_sha256"))
 if not verify_history(history) or not verify_decision(pdec): raise EvidenceError("PolicyProof history/decision invalid")
 if pdec.get("policy_sha256")!=policy.get("policy_sha256") or pdec.get("policy_version")!=policy.get("version"): raise EvidenceError("PolicyProof decision policy pin mismatch")
 ev=pdec.get("evidence",{})
 required={"roundtable_envelope_sha256":rt_env["envelope_sha256"],"roundtable_decision_sha256":rt_dec["decision_sha256"],
  "plugin_evidence_sha256":pe["envelope_sha256"],"plugin_decision_sha256":pd["decision_sha256"]}
 if any(ev.get(k)!=v for k,v in required.items()): raise EvidenceError("PolicyProof evidence substitution")
def verify_authority_decision(auth,registry,policy,receipts,challenges,evidence,work):
 add(Path(work))
 from authorityproof.integration import verify_decision
 from authorityproof.core import verify_registry,verify_policy,verify_chain
 from authorityproof.audit import NonceLedger
 if not verify_decision(auth): raise EvidenceError("AuthorityProof decision digest or execution invariant invalid")
 if auth.get("decision") not in ("ALLOW","BLOCK"): raise EvidenceError("AuthorityProof verdict invalid")
 verify_registry(registry); verify_policy(policy)
 ledger_path=Path(work)/"AuthorityProof/examples/nonce-ledger.jsonl"
 used=NonceLedger(ledger_path).verify()["nonce_hashes"]
 if receipts:
  chain=verify_chain(receipts,challenges,registry,policy,evidence,used_nonce_hashes=used)
  if not chain.get("valid") or auth.get("authority_chain",{}).get("valid") is not True:
   raise EvidenceError("AuthorityProof receipts do not match live authority decision")
  if auth.get("authority_chain",{}).get("roles")!=chain.get("roles"):
   raise EvidenceError("AuthorityProof decision role list differs from verified receipts")
 else:
  if auth.get("authority_chain",{}).get("valid") is True:
   raise EvidenceError("AuthorityProof claims a valid chain but live receipt set is empty")
 return {"valid":not not receipts,"receipts":len(receipts),"production_authenticated":False if not receipts else chain.get("production_authenticated",False)}
