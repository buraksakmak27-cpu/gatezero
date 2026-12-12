# Compliance & Cyber-Insurance Evidence Pack (AIUC-1, EU DORA, SOC 2)

[← GateZero README](../README.md) · [All docs](README.md)

Turn the artifacts GateZero already produces (the policy, the signed hash-chained audit log, ActionReceipts, ReversalReceipts and RemediationClaims) into one **Ed25519-signed, offline-verifiable evidence bundle** for auditors and underwriters:

```bash
gatezero compliance export --policy policy.yaml --audit audit.jsonl --receipts ./receipts   --key gatezero.key --framework all --out evidence.json --markdown evidence.md --strict
gatezero compliance verify evidence.json --public-key gatezero.pub     # exit 0 valid, 1 tampered/invalid
```

- 18 controls: **AIUC-1.1–1.6** (data-flow isolation, spend envelopes, human oversight, tool integrity, zero standing secrets, reversible accountability), **DORA Art. 6, 9, 10, 11, 17, 28** and **SOC 2 CC6.1, CC6.6, CC6.7, CC7.2, CC7.3, CC8.1**.
- Each control is `evidenced` (configured, bound to the policy hash and, for runtime controls, backed by a verified audit log), `partial` or `not_configured`, with machine-verifiable metrics (`policyHash`, `auditChainValid`, `signedReceiptsCount`, `blockedEventsByCode`, `pinnedToolsCount`, `redactionCount`, …) and one-line remediation gaps. Evaluation is deterministic: the same inputs give a byte-identical signed bundle.
- The bundle holds counts, hashes and policy identifiers only: never tool arguments, results, decision reasons or secrets. A tampered audit log is reported (`auditChainValid: false`, failing line) and downgrades every control that relies on it; `--strict` then exits 1.
- `verify` checks the canonical `bundleDigest`, the Ed25519 signature (pinned with `--public-key`) and the bundle's internal consistency; a single changed byte is rejected. Unsigned bundles are refused unless `--allow-unsigned`.
- **Scope:** GateZero evidences technical runtime controls of agent tool calls only. It is not a certification and does not replace organizational, HR, physical or vendor-management audits; the control mapping is GateZero's own reading aid, not an official crosswalk.
