import copy,json,random,subprocess,sys,tempfile,unittest
from pathlib import Path
from datetime import datetime,timezone,timedelta
from executionproof.core import *
from executionproof.audit import Audit,TokenDecisionLedger
from executionproof.integration import collect_live,evaluate_live
ROOT=Path(__file__).resolve().parents[1]
NOW=datetime(2026,12,16,12,0,tzinfo=timezone.utc)
def request():
 return make_request("inspect","local-evidence",digest({"params":"synthetic"}),["read:evidence","verify:digest"],
  "2026-12-16T12:10:00Z",1,issued_at="2026-12-16T12:00:00Z")
def boundary(r):
 return make_boundary(r["request_sha256"],r["scope"],"2026-12-16T12:00:00Z","2026-12-16T12:05:00Z")
def authority(valid=True,roles=None):
 return {"decision":"ALLOW" if valid else "BLOCK","decision_sha256":"a"*64,
  "authority_chain":{"valid":valid,"mandatory_threshold":"3/3",
   "production_authenticated":valid,"roles":roles if roles is not None else ["muse_checkpoint","david_approval","execution_authorization"]},
  "evidence":{"synthetic_fixture":True},"synthetic_test_only":True}
def upstream(verdict="ALLOW"):
 return {k:{"decision":verdict,"decision_sha256":(str(i+1)*64)[:64],"fresh":True}
  for i,k in enumerate(("roundtable","pluginproof","policyproof","authorityproof"))}
def pre(r=None,a=None,u=None,b=None,stops=None,before="b"*64,at="b"*64):
 r=r or request(); a=a or authority(); u=u or upstream(); b=b or boundary(r)
 return verify_preconditions(r,u,a,b,stops or [{"stop":{"active":False},"external_clear_attestation":"SYNTHETIC_TEST_CLEAR"}],{"version":1,"pinned":True},NOW)
class ExecutionProofTests(unittest.TestCase):
 def test_live_integration_manifests_and_evidence_read_only(self):
  x=collect_live()
  self.assertEqual(len(x["manifests"]),16)
  self.assertTrue(all(v["valid"] for v in x["manifests"].values()))
  self.assertEqual(x["live"]["roundtable"],"BLOCK")
  self.assertEqual(x["live"]["pluginproof"],"BLOCK")
  self.assertEqual(x["live"]["policyproof"],"BLOCK")
  self.assertEqual(x["live"]["authorityproof"],"BLOCK")
  self.assertEqual(x["live"]["authority_receipts"],0)
 def test_live_verdict_block_and_execution_disabled(self):
  x=evaluate_live(now=NOW)
  self.assertEqual(x["decision"],"BLOCK")
  self.assertFalse(x["execution_capability_created"])
  self.assertFalse(x["execution_permitted"])
  self.assertFalse(x["release_executed"])
  self.assertFalse(x["boundary_available"])
 def test_request_schema_and_digest_pass(self):
  self.assertTrue(verify_request(request(),NOW)["valid"])
 def test_request_parameter_digest_tamper_rejected(self):
  r=request(); r["parameters_sha256"]="0"*64
  with self.assertRaises(RequestError): verify_request(r,NOW)
 def test_request_expiry_rejected(self):
  r=request(); r["expires_at"]="2026-12-16T11:59:00Z"; r=seal(r,"request_sha256")
  with self.assertRaises(RequestError): verify_request(r,NOW)
 def test_non_dry_run_request_rejected(self):
  r=request(); r["mode"]="LIVE"; r=seal(r,"request_sha256")
  with self.assertRaises(RequestError): verify_request(r,NOW)
 def test_empty_scope_rejected(self):
  r=request(); r["scope"]=[]; r=seal(r,"request_sha256")
  with self.assertRaises(RequestError): verify_request(r,NOW)
 def test_preconditions_require_four_upstream_allow(self):
  self.assertTrue(pre()["valid"])
  u=upstream(); u["pluginproof"]["decision"]="BLOCK"
  with self.assertRaises(AuthorizationError): pre(u=u)
 def test_missing_authority_receipts_blocks(self):
  a=authority(False,[])
  with self.assertRaises(AuthorizationError): pre(a=a)
 def test_wrong_authority_role_sequence_blocks(self):
  a=authority(True,["david_approval","muse_checkpoint","execution_authorization"])
  with self.assertRaises(AuthorizationError): pre(a=a)
 def test_authority_chain_requires_three_distinct_roles(self):
  a=authority(True,["muse_checkpoint","david_approval"])
  with self.assertRaises(AuthorizationError): pre(a=a)
 def test_policy_pin_version_mismatch_blocks(self):
  r=request()
  with self.assertRaises(AuthorizationError):
   verify_preconditions(r,upstream(),authority(),boundary(r),[{"external_clear_attestation":"SYNTHETIC_TEST_CLEAR"}],{"version":2,"pinned":True},NOW)
 def test_unpinned_policy_blocks(self):
  r=request()
  with self.assertRaises(AuthorizationError):
   verify_preconditions(r,upstream(),authority(),boundary(r),[{"external_clear_attestation":"SYNTHETIC_TEST_CLEAR"}],{"version":1,"pinned":False},NOW)
 def test_stop_active_blocks(self):
  with self.assertRaises(StopError): pre(stops=[{"stop":{"active":True}}])
 def test_stop_abort_propagates_through_nested_record(self):
  with self.assertRaises(StopError): pre(stops=[{"global":{"STOP":True}}])
 def test_boundary_attestation_passes_synthetic_only(self):
  r=request(); self.assertTrue(verify_boundary(boundary(r),r,NOW)["valid"])
 def test_boundary_forgery_rejected(self):
  r=request(); b=boundary(r); b["dry_run"]=False; b=seal(b,"attestation_sha256")
  with self.assertRaises(BoundaryError): verify_boundary(b,r,NOW)
 def test_boundary_scope_escalation_rejected(self):
  r=request(); b=boundary(r); b["scope"]=["read:evidence","write:system"]; b=seal(b,"attestation_sha256")
  with self.assertRaises(BoundaryError): verify_boundary(b,r,NOW)
 def test_boundary_request_substitution_rejected(self):
  r=request(); b=boundary(r); other=copy.deepcopy(r); other["target"]="other"; other=seal(other,"request_sha256")
  with self.assertRaises(BoundaryError): verify_boundary(b,other,NOW)
 def test_toctou_evidence_change_rejected(self):
  r=request(); b=boundary(r)
  with self.assertRaises(StaleEvidenceError): recheck_boundary("a"*64,"b"*64,r,b,NOW)
 def test_toctou_same_snapshot_passes_but_no_execution(self):
  r=request(); out=recheck_boundary("a"*64,"a"*64,r,boundary(r),NOW)
  self.assertTrue(out["fresh"]); self.assertFalse(out["execution_still_disabled"] is False)
 def test_pre_execution_proof_passes_test_fixture_only(self):
  self.assertTrue(pre()["valid"])
 def test_token_decision_is_non_bearer_and_non_executable(self):
  r=request(); proof=pre(r); t=make_token_decision(r,proof,"2026-12-16T12:00:00Z","2026-12-16T12:01:00Z")
  out=verify_token_decision(t,r,proof,NOW)
  self.assertTrue(out["valid"]); self.assertFalse(t["consumable"])
  self.assertFalse(t["execution_capability_created"]); self.assertFalse(t["execution_permitted"])
 def test_token_decision_expiry_rejected(self):
  r=request(); proof=pre(r); t=make_token_decision(r,proof,"2026-12-16T12:00:00Z","2026-12-16T12:01:00Z")
  with self.assertRaises(ReplayError): verify_token_decision(t,r,proof,datetime(2026,12,16,12,1,tzinfo=timezone.utc))
 def test_token_decision_replay_rejected(self):
  r=request(); proof=pre(r); t=make_token_decision(r,proof,"2026-12-16T12:00:00Z","2026-12-16T12:01:00Z")
  with self.assertRaises(ReplayError): verify_token_decision(t,r,proof,NOW,[t["token_id_sha256"]])
 def test_token_parameter_substitution_rejected(self):
  r=request(); proof=pre(r); t=make_token_decision(r,proof,"2026-12-16T12:00:00Z","2026-12-16T12:01:00Z")
  r2=copy.deepcopy(r); r2["parameters_sha256"]="0"*64; r2=seal(r2,"request_sha256")
  with self.assertRaises(EvidenceError): verify_token_decision(t,r2,proof,NOW)
 def test_token_ledger_hash_only_and_replay_protection(self):
  r=request(); proof=pre(r); t=make_token_decision(r,proof,"2026-12-16T12:00:00Z","2026-12-16T12:01:00Z")
  with tempfile.TemporaryDirectory() as d:
   l=TokenDecisionLedger(Path(d)/"ledger.jsonl"); l.record(t)
   self.assertNotIn("synthetic-request-1",(l.path.read_text()))
   with self.assertRaises(ValueError): l.record(t)
 def test_post_execution_schema_is_synthetic_and_no_action(self):
  r=request(); proof=pre(r); t=make_token_decision(r,proof,"2026-12-16T12:00:00Z","2026-12-16T12:01:00Z")
  post=make_post_record(r,t,{"simulated_check":"PASS"},"2026-12-16T12:02:00Z")
  self.assertTrue(verify_seal(post,"post_record_sha256"))
  self.assertFalse(post["action_performed"]); self.assertFalse(post["execution_permitted"])
  self.assertEqual(post["mode"],"SIMULATED_ONLY")
 def test_audit_redacts_token_and_hash_chains(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"audit.jsonl"; a=Audit(p)
   a.append({"event":"decision","token":"never-write-this","decision":"BLOCK"})
   self.assertNotIn("never-write-this",p.read_text()); self.assertTrue(a.verify()["valid"])
   p.write_text(p.read_text().replace('"decision":"BLOCK"','"decision":"ALLOW"'))
   with self.assertRaises(ValueError): a.verify()
 def test_audit_duplicate_event_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   a=Audit(Path(d)/"audit.jsonl"); a.append({"event":"same"})
   with self.assertRaises(ValueError): a.append({"event":"same"})
 def test_fuzz_request_schema_mutations_fail_closed(self):
  rng=random.Random(16016); base=request()
  for key in ("schema","request_id","action","target","parameters_sha256","scope","issued_at","expires_at","policy_version","mode","request_sha256"):
   x=copy.deepcopy(base); x[key]=rng.choice([None,False,-1,"bad",[],{}])
   with self.assertRaises(ExecutionProofError): verify_request(x,NOW)
 def test_decision_digest_and_disabled_invariant(self):
  r=evaluate(request(),upstream(),authority(),boundary(request()),[{"stop":{"active":False},"external_clear_attestation":"SYNTHETIC_TEST_CLEAR"}],
   {"version":1,"pinned":True},NOW,"a"*64,"a"*64)
  self.assertEqual(r["decision"],"ALLOW"); self.assertTrue(verify_decision(r))
  self.assertFalse(r["execution_capability_created"]); self.assertFalse(r["execution_permitted"])
  r["execution_permitted"]=True; self.assertFalse(verify_decision(r))
 def test_cli_live_verdict_blocks(self):
  with tempfile.TemporaryDirectory() as d:
   out=Path(d)/"decision.json"; audit=Path(d)/"audit.jsonl"
   cmd=[sys.executable,"-m","executionproof","evaluate-live","--out",str(out),"--audit",str(audit)]
   p=subprocess.run(cmd,cwd=ROOT,capture_output=True,text=True)
   self.assertEqual(p.returncode,2,p.stdout+p.stderr)
   result=json.loads(out.read_text()); self.assertEqual(result["decision"],"BLOCK")
   self.assertTrue(verify_decision(result)); self.assertTrue(Audit(audit).verify()["valid"])
 def test_missing_external_stop_clear_attestation_blocks(self):
  with self.assertRaises(StopError): pre(stops=[{"stop":{"active":False}}])
if __name__=="__main__": unittest.main(verbosity=2)
