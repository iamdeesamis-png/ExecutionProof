# ExecutionProof — Repo 16

Verifier-only execution-control proof for RoundTable, PluginProof, PolicyProof and AuthorityProof. Python standard library only. Reads 12 source repositories plus the four governance repositories (16 total) and verifies their manifests and evidence links.

## Hard boundary

**Execution capability is not implemented and cannot be created.** There is no process launcher, command dispatcher, plugin invoker, network client, installer, release function, OS execution interface or execution adapter. Every decision record fixes execution_capability_created=false, execution_permitted=false, release_authorized=false and release_executed=false.

An ALLOW in synthetic unit tests means only that the verifier's hypothetical preconditions passed. It is not a real authorization and cannot be redeemed. The optional one-time token model is a non-bearer synthetic decision record; it is marked non-consumable and cannot be used to execute anything.

## Inputs and proof chain

1. ExecutionRequest/1 — action, target, SHA-256 parameters digest, explicit scope, issue/expiry, pinned policy version and DRY_RUN mode.
2. RoundTable — verified envelope and decision digests.
3. PluginProof — verified plugin evidence and combined decision, bound to RoundTable.
4. PolicyProof — verified policy/history/pin and decision, bound to RoundTable + PluginProof.
5. AuthorityProof — independently verified authority decision, registry, policy, receipt and challenge chain. Requires Muse checkpoint -> David approval -> execution authorization, distinct principals and 3/3.
6. ExecutionBoundaryAttestation/1 — request-bound scope, sandbox/isolation assertions, least privilege, network disabled, filesystem read-only and dry-run. The supplied test fixture is explicitly synthetic and does not prove real isolation.
7. TOCTOU recheck — exact evidence snapshot must match at the boundary; request and boundary expiry are rechecked.
8. STOP — any active STOP blocks; absence of a separately verified external STOP-clear attestation also blocks.
9. Synthetic postcondition record — schema for simulated verification only; action_performed is always false.

## Decision conditions

Pre-execution proof requires all four upstream decisions ALLOW and fresh, AuthorityProof 3/3 independently authenticated receipts, pinned policy version, explicit verified STOP-clear, request and boundary validity, least-privilege dry-run attestation, and unchanged evidence snapshot at the boundary. Any missing, stale, substituted, malformed or untrusted evidence fails closed.

## Synthetic token model

A short-lived (maximum 120 seconds), request/proof-bound, single-use token decision record is available only in synthetic tests. Only its hash identifier can be recorded in the replay ledger. It is explicitly non-bearer, non-consumable, non-executable and creates no capability. Live BLOCK decisions never issue one.

## CLI

    python3 -m executionproof verify-sources
    python3 -m executionproof evaluate-live
    python3 -m executionproof verify-audit
    python3 -m executionproof verify-token-ledger

Live BLOCK exits with code 2. Audit and replay ledgers are local hash-chained records.

## Current live disposition

Expected and verified: BLOCK. RoundTable BLOCK; PluginProof BLOCK; PolicyProof BLOCK; AuthorityProof BLOCK with 0/3 receipts. External STOP-clear is NOT AVAILABLE. No live execution-boundary attestation is present. Execution remains disabled.
