# Prompt-Injection Isolation (Information Flow Control)

[← GateZero README](../README.md) · [All docs](README.md)

GateZero can't tell whether a model obeyed instructions hidden in an email or a web page, and it doesn't try. Instead, it tracks **where data came from**, deterministically:

1. Every agent session (MCP connection) starts with `integrity: "trusted"`.
2. When a tool marked `untrusted_source` (reading email, web pages, public issues) returns output to the agent, the session becomes `integrity: "untrusted"`. GateZero records the provenance: tool, server, requestId, labels and time. This is one-way; only a new session starts clean.
3. From then on, every tool marked `requires_trusted_context` is **structurally blocked** with `TAINT_VIOLATION`, even though its `allow` rule still matches. The tool is blocked because untrusted data could have steered the call, whatever its arguments look like.

```yaml
isolate_untrusted_flow: true   # after taint, every tool not marked read_only needs a trusted context
on_tainted: deny               # default; or require_approval
rules:
  - { id: read-mail, effect: allow, server: workspace, tools: [read_email],
      untrusted_source: true, taint_labels: [external-email], read_only: true, reason: Reading mail taints the session }
  - { id: send-mail, effect: allow, server: workspace, tools: [send_email],
      requires_trusted_context: true, reason: Egress only from a clean session }
  - { id: file-issue, effect: allow, server: workspace, tools: [create_issue],
      requires_trusted_context: true, on_tainted: require_approval, reason: A human releases each one }
```

- **`on_tainted: require_approval` (one-shot declassification):** the call is held for a human. The console and Slack show the taint provenance. Approving runs only that exact call (bound to the SHA-256 of its arguments, single-use). The session stays untrusted.
- **Combined conservatively:** flags are combined over *all* matching rules. Any `untrusted_source` taints the session, and any `requires_trusted_context` applies. Under isolation, a tool is exempt only if *every* matching rule says `read_only`. `require_approval` applies only if every matching rule agrees. Rule order can never switch a check off.
- **Evidence:** every audit entry carries `integrity`, plus `taintSources` once the session is tainted and `declassifiedBy` on a released call, all inside the hash chain. Action receipts carry the same claims, signed.
- **Counterparties:** `createGateZeroVerifier({ ..., requireTrustedContext: true })` accepts a request only if its `X-GateZero-Proof` envelope carries a fresh, gateway-signed receipt that says `trusted`. The receipt (`createAgentProofHeader({ ..., contextReceipt })`) is bound into the PoP signature and must be signed by an active key in the issuer's registry. A tainted session gets `403 TAINTED_SESSION_REJECTED`.

```bash
npm run demo:isolation   # clean send → ALLOWED; read a poisoned email → the same send → BLOCKED; one-shot declassification
```

Template: [`policies/example-isolation.yaml`](../policies/example-isolation.yaml).
