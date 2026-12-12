# Spend Mandates & Budget Envelopes

[← GateZero README](../README.md) · [All docs](README.md)

A policy `budget` block puts a hard money envelope around metered tools (see `policies/example-stripe.yaml`):

```yaml
budget:
  currency: USD
  max_per_call_minor: 5000          # $50.00: above -> DENY
  approval_threshold_minor: 1000    # above $10.00: allow is escalated to require_approval
  window_limit_minor: 20000         # $200.00 ...
  window_seconds: 86400             # ... per rolling 24 h
  cost_extractors:
    - { tools: [create_refund], arg: amount, unit: minor }   # or unit: major ("12.50"), or fixed_cost_minor
```

- **Integer minor units only.** `major` amounts are parsed exactly (at most 2 decimals; `"12.345"` is rejected). No floating-point arithmetic anywhere in budget math.
- **Fail-closed cost extraction.** A metered call whose amount is missing, negative, non-finite, the wrong type or beyond `Number.MAX_SAFE_INTEGER` is denied.
- **Two-phase reservation.** The amount is reserved synchronously before the call is forwarded or a human is asked, so concurrent calls can't race past a cap (20 parallel $20 calls against a $50 cap: exactly 2 run). Released on deny, expiry or cancellation; committed once the downstream call was attempted.
- **Delegated spend mandates.** Delegation tokens can carry `budget: { currency, maxPerCallMinor, maxTotalMinor }`. A child may add or narrow a mandate, never drop, widen or re-currency it (`PRIVILEGE_ESCALATION`). Every mandate on the chain is enforced, so siblings share their parent's total.
- **Evidence.** Audit entries and signed action receipts carry `spend: { amountMinor, currency }`; `verify-receipt` prints it. `GET /budget` (Bearer) and the console show the remaining envelope.
- **Limits:** one currency per policy, no conversion; `major` assumes 2 decimal places (use `minor` for zero-decimal currencies); budget and mandate totals are in memory and reset on restart.
