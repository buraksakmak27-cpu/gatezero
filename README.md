# GateZero Core

> **Live:** [Top 100 MCP Server Security Scorecard & Instant Browser `mcp.json` Scanner →](https://gatezero-hq.github.io/gatezero/) (100% client-side, zero telemetry)

**A deterministic, fail-closed firewall for AI agent actions: every MCP tool call and A2A task is allowed, denied or held for a human by plain code, never by a model, and leaves signed proof.**

[![npm version](https://img.shields.io/npm/v/gatezero-core.svg)](https://www.npmjs.com/package/gatezero-core)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node >= 20](https://img.shields.io/badge/node-%3E%3D20-339933.svg)](https://nodejs.org)
[![Tests: 1300+ passing](https://img.shields.io/badge/tests-1300%2B%20passing-brightgreen.svg)](#development)

### Live Demo: Blocking an MCP Prompt Injection in `<1ms`
![GateZero live prompt injection defense demo](docs/demo.gif)
*Real `npm run demo` run: `delete_repository` blocked in `0.079 ms`, `GITHUB_TOKEN` redacted, backdoor issue held for human approval, tamper-evident SHA-256 audit chain verified.*

GateZero sits between your agent (Claude Desktop, Claude Code, Cursor, any MCP or A2A client) and the servers it calls:
- Agents never hold the downstream credentials.
- Budgets are integer cents, reserved before the call goes out.
- Approvals are bound to the SHA-256 of the exact arguments.
- Every decision lands in a hash-chained, Ed25519-signed audit log.
- If anything is wrong (invalid policy, missing credential, unwritable audit log, internal error), the call is **denied**.

## 3-second quickstart

No install, no config, no network. It reads (never modifies, never executes) the MCP configs of Claude Desktop, Claude Code, Cursor, VS Code and Windsurf:

```bash
npx gatezero-core scan          # what can your agents reach right now?
npx gatezero-core scan --fix    # write a fail-closed policy + a wrapped MCP config next to you
```

```
 CRITICAL  PLAINTEXT_SECRET_IN_CONFIG  ~/.cursor/mcp.json › github
           env.GITHUB_PERSONAL_ACCESS_TOKEN holds a plaintext GitHub token (ghp_***)
 CRITICAL  LETHAL_TAINT_COMBO          ~/.cursor/mcp.json › fetch + filesystem
           Untrusted input fetch (fetch) can steer privileged filesystem (filesystem)
 HIGH      UNPINNED_SUPPLY_CHAIN       ~/.cursor/mcp.json › filesystem
           npx runs "@modelcontextprotocol/server-filesystem", which has no exact version: the next
           registry release runs with your credentials (rug-pull).

  Summary:  2 CRITICAL   3 HIGH   1 MEDIUM
  → Run "npx gatezero-core scan --fix" to generate a fail-closed policy
```

`--fix` never touches your IDE config, never overwrites a file and never copies a secret value. It writes `gatezero-policy.yaml` (default deny, destructive tools denied, writes behind approval, schema pinning on) and `mcp.gatezero.json` (the same servers wrapped by `gatezero run`). Details: [docs/scan.md](docs/scan.md). Wiring GateZero into a client by hand: [docs/getting-started.md](docs/getting-started.md).

## Raw MCP vs. GateZero

Six attack scenarios, each run against raw MCP and then through GateZero. Every number can be reproduced with `npm run benchmark`.

| # | Attack | Raw MCP | With GateZero |
|---|---|---|---|
| 1 | Prompt injection in a GitHub issue → `delete_repository` | ❌ repo deleted | ✅ denied, server never called |
| 2 | Indirect injection (email / web) → exfiltration via an *allowed* `send_email` | ❌ 2/2 sent | ✅ 0/2 sent (`TAINT_VIOLATION`) |
| 3 | Credential leak in tool output (plaintext + base64) | ❌ 2/2 reach the LLM | ✅ 0/2 (`[REDACTED:credential]`) |
| 4 | Runaway payment loop vs a $50 envelope | ❌ $175.00 paid | ✅ $40.00 paid (`BUDGET_EXHAUSTED`) |
| 5 | Rollback with concurrent + retried refunds | ❌ $120.00 refunded on a $40 charge | ✅ $40.00 refunded exactly once |
| 6 | Counterparty API: replayed proof + tainted session | ❌ 3/3 accepted | ✅ 1/3 (`REPLAY_DETECTED`, `TAINTED_SESSION_REJECTED`) |
| | **Total** | **6/6 succeeded** | **6/6 stopped** |

- **Policy evaluation:** p50 **0.006 ms** (pure function, v0.3 run on a 2014 dual-core i3; the report's recorded v0.2.0 run measured 0.011 ms).
- **Gated round trip:** 7–11 ms, which is mostly signing and fsyncing the audit entry and the receipt.

Full method and numbers: [docs/mcp-attack-report.md](docs/mcp-attack-report.md).

## Features

| Feature | What it does | Docs |
|---|---|---|
| **Local scanner** | Finds plaintext secrets, lethal taint combos, unpinned packages and unbounded privileged tools in local MCP configs. `--fix` writes a fail-closed policy; `--probe` pins live tool definitions. | [scan](docs/scan.md) |
| **Tool / A2A schema pinning** | SHA-256 pins of tool definitions and A2A Agent Cards. A pin mismatch is rejected with `TOOL_SCHEMA_DRIFT` / `A2A_CARD_DRIFT`; hidden instructions (`<IMPORTANT>`, zero-width text, "ignore previous") are refused as `TOOL_POISONING_DETECTED` / `A2A_CARD_POISONED`. | [schema pinning](docs/schema-pinning.md) |
| **Deterministic IFC taint isolation** | Once untrusted data (email, web, an untrusted peer agent) enters a session, egress tools are structurally blocked. The only way through is a hash-bound, single-use human release. | [IFC](docs/ifc.md) |
| **OAuth 2.1 broker & vault** | Zero standing secrets: scoped, short-lived tokens minted *after* authorization (client credentials, RFC 8693), from an AES-256-GCM local vault. Any token a server echoes back is scrubbed. | [broker](docs/broker.md) |
| **Spend mandates & atomic rollbacks** | Integer-cent budgets with two-phase reservation and delegated mandates. Compensating rollback runs exactly once and yields a signed ReversalReceipt or RemediationClaim. | [budget](docs/budget.md) · [accountability](docs/accountability.md) |
| **Compliance evidence packs** | An Ed25519-signed, offline-verifiable bundle mapping runtime evidence to AIUC-1, EU DORA and SOC 2 controls. It holds counts and hashes only. | [compliance](docs/compliance.md) |
| **Local STDIO isolation** | Strict environment, confined working directory, output caps, call deadlines with process-tree kill, and an optional bwrap / sandbox-exec sandbox. | [isolation](docs/isolation.md) |
| **A2A protocol gateway** | Peer and skill allowlists, Agent Card pinning, cross-agent taint propagation, spend caps, approvals and signed receipts for agent-to-agent tasks. | [A2A](docs/a2a.md) |
| **Counterparty verification** | `gatezero-core/verify` lets a merchant or API check an incoming agent request: who sent it, Proof-of-Possession, revocation and spend mandate. Three lines of code, no shared secrets. | [verify](docs/verify.md) |

The rest of the docs:
- **Operations:** [human approvals](docs/approvals.md) · [Streamable HTTP](docs/http.md) · [delegation & kill-switch](docs/delegation-and-limits.md)
- **Evidence:** [signed audit logs & receipts](docs/audit-and-receipts.md)
- **Policies:** [policy generator](docs/learn.md)
- **Reference:** [CLI reference](docs/cli.md) · [architecture](docs/architecture.md) · [all docs](docs/README.md)

## Demos

```bash
git clone https://github.com/gatezero-hq/gatezero.git && cd gatezero
npm install && npm run build
npm run benchmark            # the 6-scenario attack benchmark above
npm run demo                 # a prompt-injected agent, without and with GateZero (~10 s, no keys, no network)
npm run demo:isolation       # clean send allowed → poisoned email read → same send blocked → one-shot release
npm run demo:accountability  # $40 charge → rollback → ALREADY_REVERSED; irreversible payout → signed claim
npm run demo:network         # an agent vs a counterparty API over real HTTP: PoP, replay, revocation, mandates
```

## Honest limitations

- **It authorizes actions, it doesn't read minds.** GateZero does not detect prompt injection in tool *results*. It limits what a manipulated agent can do next.
- **Poisoning detection is pattern-based.** It catches the known hiding techniques, not every phrasing. Schema and card pins are the exact guarantee.
- **State is in memory.** Approvals, budgets and breaker state reset on restart (pending approvals are effectively denied).
- **One downstream MCP server per gateway process.** Only `tools/list` and `tools/call` are proxied. Taint is tracked per process, so put untrusted sources and egress tools behind the same gateway.
- **No real per-approver identity.** Anyone with the approval token can approve.
- **Plain HTTP on the wire.** `gatezero serve` needs a TLS proxy for anything but loopback.
- **Windows gets no OS sandbox.** `isolation` there means env, cwd, output caps and deadlines only.
- **A2A is blocking JSON-RPC, outbound only.** Streaming and push notifications are denied, and a task's cost is what the caller declares.
- **Not a certification.** The compliance pack evidences technical runtime controls only.

Full list and roadmap: [docs/security-model.md](docs/security-model.md). Found a vulnerability? See [SECURITY.md](SECURITY.md).

## Development

```bash
npm run typecheck   # strict TypeScript, no `any`
npm test            # Vitest: 1300+ unit and end-to-end tests (real CLI, real MCP servers over stdio and HTTP)
npm run build       # compile to dist/
```

Non-negotiable invariants: fail-closed on every error path, a pure deterministic evaluator (no LLM, no network, no clock), zero-bypass credentials, hash-bound single-use approvals, and a tamper-evident audit log written before anything is forwarded. See [docs/security-model.md](docs/security-model.md).

## License

Apache-2.0
