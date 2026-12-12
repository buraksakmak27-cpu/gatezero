# Signed audit logs, proof bundles and action receipts

[← GateZero README](../README.md) · [All docs](README.md)

## Signed audit logs and proof bundles

```bash
node dist/cli.js keygen --out-dir ./keys                       # Ed25519, private key written 0600
node dist/cli.js run ... --signing-key-file ./keys/gatezero-signing.key
node dist/cli.js checkpoint --file audit.jsonl --signing-key-file ./keys/gatezero-signing.key --out cp.json
node dist/cli.js verify-audit --file audit.jsonl --public-key ./keys/gatezero-signing.pub --require-signatures --checkpoint cp.json
node dist/cli.js export-proof --file audit.jsonl --public-key ./keys/gatezero-signing.pub --checkpoint cp.json --out proof.json
node dist/cli.js verify-proof --bundle proof.json --public-key ./keys/gatezero-signing.pub
```

- **Signed entries:** each entry's hash is signed, so someone who edits the log and rebuilds the hash chain still fails verification at the first line.
- **Checkpoints:** a signed checkpoint (`seq`, last hash, policy hash) stored outside the gateway host also detects truncation.
- **Proof bundles:** `export-proof` refuses to export a log that does not verify. The resulting bundle can be checked offline by an auditor who only has the public key.

## Portable Action Receipts

With a signing key configured (`--signing-key-file` / `--signing-key-env`), every call that GateZero actually executes returns a signed **Action Receipt** in `_meta.gatezero.receipt`. This covers calls allowed by policy and calls approved by a human. A third party can check the receipt offline, with only the gateway's public key, without trusting the agent or contacting GateZero. That third party might be the API being called, an auditor, a customer or an insurer.

```jsonc
{
  "receiptVersion": "1.0", "receiptId": "…", "requestId": "…", "issuedAt": "2026-12-08T10:00:00.000Z",
  "server": "github", "tool": "create_issue",
  "argsHash": "sha256(canonical JSON of the exact arguments executed)",
  "resultHash": "sha256(canonical JSON of the scrubbed result, minus _meta.gatezero)",
  "isError": false,
  "policyHash": "…", "matchedRuleId": "approve-writes", "effect": "require_approval",
  "approval":   { "approvalId": "…", "approverId": "alice", "approvedAt": "…", "argsHash": "(same as above)" },
  "delegation": { "rootPrincipal": "user:alice", "subject": "coder-agent", "depth": 1, "chainPath": ["user:alice", "planner-agent", "coder-agent"] },
  "auditSeq": 42, "auditEntryHash": "(the execution_result entry in the signed audit log)",
  "keyId": "…", "signature": "Ed25519 over \"gatezero-receipt-v1\n\" + canonical JSON"
}
```

A receipt proves:
- **what ran:** the exact arguments and result, as hashes only;
- **under which policy:** the policy hash and the rule that matched;
- **who approved it,** if a human did;
- **who initiated it,** if a delegation chain was presented;
- **where it sits in the audit log:** the `seq` and `entryHash` of the `execution_result` entry.

It contains **only hashes**, never raw arguments, results or credentials. A counterparty that knows the arguments it received can check them:

```bash
node dist/cli.js verify-receipt --file receipt.json --public-key ./keys/gatezero-signing.pub --args-json '{"owner":"my-org","title":"Fix bug"}'
# exit 0 = valid; exit 1 = tampered, wrong key, or the arguments do not match
```

`--file` accepts a bare receipt, or the whole tool result. With a whole result, the result is checked against `resultHash` as well. In code, `verifyActionReceipt(receipt, { publicKeyPem, expectedArgs?, expectedResult? })` never throws and compares hashes in constant time.

**Guarantees and limits:**
- **Domain-separated signatures:** audit-entry, checkpoint and delegation signatures can't pass as receipt signatures.
- **No forging:** a downstream server can't inject its own `_meta.gatezero`; GateZero strips it.
- **Who gets one:** denied calls get no receipt; without a signing key nothing changes.
- **Not single-use:** a receipt is a statement that a call happened, not something you redeem. Counterparties that care about replay should track `receiptId`.
