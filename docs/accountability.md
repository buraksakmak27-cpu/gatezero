# Accountability & Reversibility

[← GateZero README](../README.md) · [All docs](README.md)

Every executed call is sealed into its audit entry and signed receipt with three things:
- **The policy:** `policyHash`, the SHA-256 of the exact policy file in force.
- **Who answers for it:** the authorizing rule's `accountability` owner and liability cap.
- **Whether it can be undone:** `reversibility`. When the rule doesn't declare it, GateZero infers it: `read_only` → `reversible`, a `compensation` block → `compensable`, anything else → `irreversible`.

```yaml
- id: charge-customers
  effect: allow
  server: payments
  tools: [charge]
  reason: The agent may charge up to $500.00
  accountability: { owner: payments-ops, liability_cap_cents: 50000, currency: USD }
  compensation:
    tool: refund_charge
    arg_map: { charge_id: $result.charge_id, amount_cents: $args.amount_cents, currency: $args.currency }
    window_seconds: 86400
```

- **Sealed compensation plan:** when a compensable call succeeds, GateZero builds its compensation plan from the call's arguments (`$args.<path>`) and its structured result (`$result.<path>`). The plan is the tool, the mapped arguments, their hash and an expiry, and it is covered by the receipt's signature. If any mapped value is missing, no plan is sealed. If a mapped value would carry redacted data (PII) or a credential, the plan is withheld so it never enters a receipt. Map identifiers only.
- **`gatezero rollback` / `executeRollback`:** verifies the receipt's Ed25519 signature first. With `--audit-log`, it also checks the hash chain and the receipt's link into it. It then checks the window (`COMPENSATION_WINDOW_EXPIRED`) and claims the receipt in a reversal ledger. The ledger uses atomic exclusive file creation, so this holds across processes too. Only then does it run exactly the sealed call. The result is a signed `ReversalReceipt` that links to the original by id and SHA-256 and repeats its `policyHash`.
  - A second rollback gets `ALREADY_REVERSED`.
  - A failed or interrupted attempt is never retried automatically (`REVERSAL_ATTEMPTED`): a failed refund may still have gone through.
- **`gatezero claim` / `createRemediationClaim`:** for irreversible actions, failed compensations or disputes. It produces a self-contained, signed `RemediationClaim` that embeds the original receipt and, if any, the failed reversal. It binds `policyHash`, `integrity`, `taintSources`, `accountability`, `reversibility`, the reason and the claimed amount, which may not exceed the liability cap. Claims that contradict the receipt are refused, for example `irreversible_action` on a compensable call.
- **Offline verification:** `verifyReversalReceipt`, `verifyRemediationClaim` and `verifyAccountabilityChain` are exported from `gatezero-core/verify`; `gatezero verify-reversal` and `gatezero verify-claim` are the CLI versions. They need only public keys and the JSON, and a chain resolves to `active`, `reversed`, `compensation_failed` or `claimed`.

```bash
gatezero rollback --receipt receipt.json --public-key gw.pub --policy policy.yaml --server payments \
  --signing-key-file gw.key --actor ops:dana --reason "duplicate charge" \
  --ledger-dir ./reversals --audit-log audit.jsonl --out reversal.json
gatezero claim --receipt payout.json --public-key gw.pub --signing-key-file gw.key --claimant acme-finance \
  --kind irreversible_action --reason "duplicate payout" --amount-minor 125000 --currency USD --out claim.json
gatezero verify-claim --file claim.json --public-key gw.pub
npm run demo:accountability   # $40 charge → rollback → ALREADY_REVERSED; irreversible payout → signed claim
```

The rollback calls the downstream server directly with the server's own credentials. Its authorization is the sealed plan inside the gateway-signed receipt (exact tool and argument hash), not a fresh policy decision. Template: [`policies/example-accountability.yaml`](../policies/example-accountability.yaml).
