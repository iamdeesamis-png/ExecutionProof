# ExecutionProof security model

- Verifier only. No execution capability, command runner, process launch, plugin execution, network client, installer or release adapter exists.
- Python standard library only in runtime package.
- Reads 12 source repos, RoundTable, PluginProof, PolicyProof and AuthorityProof; verifies 16 SHA-256 manifests and evidence links. Upstream repositories are read-only.
- Request binds action, target, parameters digest, scope, policy version, issue/expiry and DRY_RUN mode.
- Four upstream decisions must be ALLOW and fresh. AuthorityProof must independently verify all three distinct mandatory roles and receipt chain.
- No active STOP and a separately verified external STOP-clear attestation are both required. Missing STOP-clear evidence is BLOCK.
- Boundary assertions bind exact request and scope, least privilege, read-only filesystem, disabled network and dry-run. Synthetic fixture labels are not production isolation proof.
- TOCTOU snapshot must be identical at preflight and boundary recheck. Timestamps are local evidence, not trusted time.
- Synthetic token decision records are non-bearer, non-consumable and non-executable; the hash-only ledger only detects duplicate/replayed decision IDs.
- Postcondition record is a schema/example for simulation only; no action is performed.
- Audit is redacted and hash-chained but not externally anchored.
- No production identity provider, public-key signing infrastructure, hardware isolation attestor, trusted timestamping or external STOP-clear witness is configured.
- All output records force execution capability/permitted/release flags false.
