# Security model, known limits and roadmap

[← GateZero README](../README.md) · [All docs](README.md)

## Security guarantees

All guarantees are enforced in code and covered by the test suite (1300+ Vitest tests). It includes end-to-end tests that spawn the real CLI against real MCP servers over stdio and Streamable HTTP.

| Guarantee | What it means | Where it's tested |
|---|---|---|
| **Fail-closed** | The gateway refuses to start on any of these: invalid or unknown policy keys, `default: allow`, a missing credential, a corrupted audit chain, a weak or missing token, a plaintext remote URL. At runtime, any evaluation error, audit-write failure, breaker trip or internal error denies the call and nothing is forwarded. | `tests/policy/`, `tests/proxy/cli.test.ts`, `tests/proxy/gateway.test.ts`, `tests/limits/` |
| **Deterministic policy** | Evaluation is a pure function: no LLM, no network, no clock, no user regex (ReDoS-safe glob and fixed operators). Precedence is `deny > require_approval > allow > default deny`. A decision typically takes 0.05–0.2 ms; CI asserts p95 < 5 ms on a 500-rule policy. | `tests/policy/evaluator.test.ts`, `performance.test.ts` |
| **Zero-bypass credentials** | Secrets are resolved from env/files at startup and injected only into the downstream process env or the outbound HTTP headers. Responses and errors are scrubbed of credential values (raw, JSON-escaped, URL-encoded, base64) and secret patterns. | `tests/config/`, `tests/proxy/env-scrub.test.ts`, `tests/proxy/http-e2e.test.ts` |
| **SHA-256 approval binding** | An approval is valid only for the same server + tool + SHA-256 of RFC 8785-canonical arguments, within its TTL, once. Comparisons are constant-time. Every approval channel (console, Slack, CLI) goes through the same store. | `tests/approval/`, `tests/proxy/e2e.test.ts` |
| **Information flow control** | Session integrity is a one-way `trusted → untrusted` state set when an `untrusted_source` tool's output is returned to the agent. It is passed into the pure evaluator like the timestamp. Tools that need a trusted context are then denied (`TAINT_VIOLATION`) or released only by a hash-bound, single-use human declassification. | `tests/ifc/`, `tests/policy/ifc.test.ts`, `tests/verify/trusted-context.test.ts` |
| **Exactly-once compensation** | A rollback runs only the plan sealed in a verified receipt, within its window, after an atomic ledger claim. It never runs twice, even concurrently or across processes. Reversal receipts and remediation claims are domain-separated Ed25519 signatures, cryptographically linked to the original receipt and policy. | `tests/accountability/` |
| **Tamper-evident audit log** | Every decision and event is appended as canonical JSON with `prevHash`/`entryHash`, redacted before hashing, and optionally Ed25519-signed. Signed checkpoints catch truncation, and proof bundles verify offline. | `tests/audit/` (every single-character edit is detected) |

## Current scope and roadmap

**v0.3.x: known limits**
- One downstream MCP server per gateway process. Only `tools/list` and `tools/call` are proxied; resources, prompts and other MCP features are not exposed.
- Approvals and breaker state are kept in memory. Restarting GateZero drops pending approvals (they are effectively denied) and clears a tripped kill-switch.
- Anyone holding the approval token can approve, under any `approverId`; Slack approvals carry the Slack user id. There is no per-approver identity or role model yet.
- `agentId` in the audit log is the MCP client's self-reported name, unless a delegation chain is present. Delegation chains presented to the gateway prove who *granted* a scope, not who *presents* it: a stolen chain can be replayed there until it expires. (Counterparties using `gatezero-core/verify` require Proof-of-Possession.)
- `gatezero serve` speaks plain HTTP. Terminate TLS in front of it for anything but loopback. All HTTP clients share one Bearer token.
- Credential scrubbing catches exact values and common encodings, not arbitrary transformations (e.g. reversed or split across outputs).
- GateZero enforces policy on tool calls. It does not detect prompt injection in tool *results*. Downstream servers are only sandboxed with opt-in `isolation.os_sandbox` (Linux bwrap / macOS sandbox-exec); on Windows, isolation is limited to env, cwd, output caps and deadlines. Tool-poisoning detection inspects tool *definitions* with fixed patterns: it catches the known hiding techniques, not every possible phrasing; schema pins are the exact guarantee.
- Schema pins are checked on each `tools/list` the agent (or a first call) triggers. A definition that changes between two listings is caught at the next listing; until then, the agent holds the text it was shown, which was already verified.
- `gatezero scan` classifies servers by name and package (heuristic, offline). It never executes anything unless `--probe` is passed.
- Taint is tracked per MCP session inside one gateway process. With one downstream server per process, an agent connected to two GateZero processes (e.g. mail and GitHub) has two independent taint states: put the untrusted source and the egress tools behind the same gateway. A context receipt attests the session as of its `issuedAt` (default freshness 300 s), so the agent runtime must attach its latest receipt.
- The A2A gateway proxies blocking JSON-RPC (`message/send`, `tasks/send`, `tasks/get`, `tasks/cancel`): streaming (`message/stream`, SSE) and push notifications are denied. A task's cost is what the caller declares in `metadata.cost_cents`; inbound A2A traffic from remote agents is not proxied (peers can verify `X-GateZero-Taint` with `verifyTaintHeader`).

**Next (planned)**
- **Proof-of-Possession at the gateway too:** require the `X-GateZero-Proof` envelope (already enforced by `gatezero-core/verify` for counterparties) on `_meta.gatezero.delegation`.
- **Persistent approval store** (and persistent breaker state) that survives restarts.
- **npm publish** (`npx gatezero`), plus per-approver tokens/identity.
