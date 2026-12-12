# Architecture

[← GateZero README](../README.md) · [All docs](README.md)

Autonomous agents are starting to move money and change production systems. GateZero makes every action they take **bounded, approved and provable**, on both sides of the transaction:

- **Hard spend mandates.** Budgets are integer minor units (cents), never floating point. A per-call cap, a rolling window cap and a per-agent delegated mandate are all reserved *before* the call goes out, so 20 parallel calls can't race past a $50 limit. A call whose cost can't be determined exactly is denied.
- **One-click human approval above a threshold.** A $9 refund goes straight through. A $15 refund pauses until a human clicks **Approve** in Slack or the local web console. The approval is bound to that exact tool, the SHA-256 of its arguments and a short TTL, and works once.
- **Portable Ed25519 action receipts.** Every executed call returns a signed receipt (who, what, which policy, which approver, how much was spent) that anyone can verify offline. Every decision lands in a hash-chained, signed audit log.
- **A 3-line verifier for the other side.** Merchants, SaaS APIs and remote MCP servers use `gatezero-core/verify` to check an incoming agent:
  - which company and which human initiated it;
  - that the caller holds the agent's private key (Proof-of-Possession, replay-proof);
  - that nothing has been revoked;
  - that its spend mandate covers the charge.

  No shared secrets, no account at the agent's company.

Under the hood, decisions are made by plain deterministic code, never by a model: the same call against the same policy always gets the same answer. Agents never hold the downstream API credentials. If anything goes wrong (invalid policy, missing credential, audit log not writable, internal error), the call is **denied**.

```
AI agent (Claude Desktop, Cursor, any MCP client)
   │  MCP over stdio (gatezero run)  or  Streamable HTTP + Bearer token (gatezero serve)
   ▼
GateZero ── kill-switch ── delegation chain ── policy (pure function) ── budget: extract cost + RESERVE
   │
   ├── deny ─────────────► isError result, server never called, reservation released
   ├── allow ────────────► forward ─┐
   └── require_approval ─► human approves/denies (Slack button, web console, CLI, API)
       (policy, or spend      └── approved: bound to tool + SHA-256(args) + TTL, single use ─┐
        above threshold)                                                                    ▼
                     downstream MCP server: local process (stdio, ONLY its own credentials)
                                            or remote Streamable HTTP (secret headers injected)
                                                                                            │
   ◄── scrubbed response + Ed25519 action receipt (spend committed) ◄───────────────────────┘

   every step ──► append-only, SHA-256 hash-chained, redacted, Ed25519-signed audit log (JSONL)

Agent ── X-GateZero-Proof (delegation chain + PoP signature) ──► counterparty API
                                                                 createGateZeroVerifier():
                                                                 issuer keys (.well-known) · revocation
                                                                 PoP + replay · spend mandate
```
