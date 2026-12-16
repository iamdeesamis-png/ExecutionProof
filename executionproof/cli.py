import argparse,json,sys
from pathlib import Path
from .core import *
from .integration import collect_live,evaluate_live
from .audit import Audit,TokenDecisionLedger
ROOT=Path(__file__).resolve().parents[1]
def write(path,value):
 p=Path(path); p.parent.mkdir(parents=True,exist_ok=True); p.write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
def main():
 p=argparse.ArgumentParser(prog="executionproof",description="Verifier-only execution-control proof. Never executes.")
 s=p.add_subparsers(dest="cmd",required=True)
 s.add_parser("verify-sources")
 x=s.add_parser("evaluate-live"); x.add_argument("--out",default=str(ROOT/"examples/live-execution-decision.json")); x.add_argument("--audit",default=str(ROOT/"examples/execution-audit.jsonl"))
 x=s.add_parser("verify-audit"); x.add_argument("path",nargs="?",default=str(ROOT/"examples/execution-audit.jsonl"))
 x=s.add_parser("verify-token-ledger"); x.add_argument("path",nargs="?",default=str(ROOT/"examples/token-decision-ledger.jsonl"))
 args=p.parse_args()
 try:
  if args.cmd=="verify-audit": print(json.dumps(Audit(args.path).verify(),indent=2)); return 0
  if args.cmd=="verify-token-ledger": print(json.dumps(TokenDecisionLedger(args.path).verify(),indent=2)); return 0
  if args.cmd=="verify-sources":
   x=collect_live(); print(json.dumps(x["manifest_summary"],indent=2)); return 0
  x=evaluate_live()
  write(args.out,x)
  audit=Audit(args.audit).append({"event":"live-execution-control-verdict","decision":x["decision"],
   "decision_sha256":x["decision_sha256"],"request_sha256":x["request_sha256"],
   "live_sources":x["live_sources"],"checks":x["checks"],"execution_capability_created":False,
   "execution_permitted":False,"manifest_summary":x["manifest_summary"]})
  print(json.dumps({"decision":x["decision"],"reasons":x["reasons"],"decision_sha256":x["decision_sha256"],
   "checks":x["checks"],"live_sources":x["live_sources"],"boundary_available":x["boundary_available"],
   "manifest_summary":x["manifest_summary"],"audit":audit,
   "execution_capability_created":False,"execution_permitted":False},indent=2))
  return 0 if x["decision"]=="ALLOW" else 2
 except Exception as e:
  print(json.dumps({"status":"BLOCKED","error":type(e).__name__,"message":str(e)})); return 2
if __name__=="__main__": raise SystemExit(main())
