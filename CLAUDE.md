# GateZero Core — Engineering & Security Invariants

GateZero Core (v0.3) is an open-source, deterministic MCP (Model Context Protocol)
authorization gateway ("AI Agent Action Control"). It sits between an AI agent and
downstream MCP servers and decides, for every tool call, whether it is allowed,
denied, or held for human approval.

The rules below are **non-negotiable**. Any change that weakens one of them must be
rejected, even if it makes a feature easier to build.

## Security invariants

### 1. Fail-closed by default
- If policy evaluation throws, config is missing/invalid, a schema fails to parse,
  the approval store is unreachable, or any gateway error occurs: **DENY** the tool call.
- Never fail-open. There is no "permissive mode", no fallback to allow, no
  `catch { return allow }`.
- Unknown tools, unknown servers, and unmatched rules resolve to the policy's
  `default` decision, which must be `deny` unless explicitly configured otherwise.
- `gatezero learn` is observe-only by default: it proxies `tools/list` and DENIES every
  `tools/call`. Forwarding calls requires the explicit, development-only `--passthrough`
  flag (with a warning banner). Learn mode is never reachable from `gatezero run` and
  must never become a fallback for it.
- Every code path that returns a decision must be exhaustive (use `never` checks on
  discriminated unions); the absence of a decision is a deny.

### 2. Deterministic policy decisions only
- Policy evaluation **MUST NOT** call an LLM, the network, or any non-deterministic source.
- The evaluator is a pure function: `(policy, request, context) -> decision`. Same
  inputs always yield the same output. Time is passed in via `context`, never read
  inside the evaluator.
- Target latency: **< 10 ms** per decision. No I/O in the hot path; policies are
  loaded and validated once at startup (or on explicit reload).

### 3. Zero-bypass principle
- Agents never receive raw downstream API secrets (tokens, keys, passwords).
- Credentials are resolved from the secret store and injected by GateZero **only
  after** authorization passes, and only for the specific downstream call.
- Secrets must never appear in tool results, error messages, logs, or approval
  prompts returned to the agent.

### 4. Cryptographic approval binding
- A human approval binds to exactly:
  - the tool name (and downstream server id),
  - the SHA-256 hash of the **canonicalized** arguments (stable key ordering, no
    insignificant whitespace),
  - a short TTL (expiry timestamp).
- An approval is single-use. Any mismatch in tool, argument hash, or an expired TTL
  invalidates it → deny.
- Compare hashes/tokens with constant-time comparison.

### 5. Tamper-evident audit logs
- Every decision (`allow` / `deny` / `require_approval` / approval granted / approval
  rejected / error) is written to the audit log.
- Each entry includes the SHA-256 hash of the previous entry (hash chain), so any
  modification, deletion, or reordering is detectable.
- Secrets and PII are redacted **before** an entry is hashed and written.
- If the audit log cannot be written, the call is denied (fail-closed applies).

## Engineering standards

- TypeScript with `strict: true`. **No `any`** (use `unknown` + narrowing / zod).
- ESM only (`"type": "module"`), Node.js >= 20.
- Validate all external input (config, policies, MCP messages) with `zod` at the boundary.
- Clean modular architecture — one responsibility per module:
  - `src/policy/`   — deterministic policy loader & evaluator
  - `src/audit/`    — hash-chained logger & redactor
  - `src/approval/` — human-in-the-loop & argument hash binding (approval API, web console, Slack)
  - `src/proxy/`    — MCP gateway: one `Gateway` enforcement pipeline, stdio (`run`) and Streamable HTTP (`serve`) front ends, stdio/HTTP downstream clients, local stdio process isolation (strict env, confined cwd, output caps, deadlines + process-tree kill, bwrap / sandbox-exec)
  - `src/config/`   — schemas & secret handling
  - `src/utils/`    — shared primitives (canonical JSON + SHA-256 used by audit and approval hashing)
  - `src/delegation/` — Ed25519 delegation chains: token issuance, scope attenuation, chain verifier
  - `src/limits/`   — blast-radius circuit breaker, rate limits & global kill-switch
  - `src/scan/`    — `gatezero scan`: offline local MCP config scanner (secrets, taint combos, unpinned packages), `--fix` wrapper policies, opt-in `--probe`; tool schema pins & poisoning detection live in `src/policy/`
  - `src/learn/`    — `gatezero learn` policy generator (records tool names only, never argument values)
  - `src/verify/`   — counterparty trust network (`gatezero-core/verify`): Proof-of-Possession request envelope, `.well-known` key registry with revocation + SSRF-guarded discovery, replay-safe request verifier
  - `src/budget/`   — spend mandates & hard budget envelopes: exact integer minor-unit cost extraction (fail-closed), synchronous two-phase reserve/commit/release ledger
  - `src/receipts/` — Ed25519-signed portable action receipts (hashes only, never raw arguments/results) & offline verifier
  - `src/accountability/` — accountability & reversibility: sealed compensation plans (`$args`/`$result` mapping), exactly-once compensating rollback + reversal ledger, signed ReversalReceipts & RemediationClaims, offline verifiers
  - `src/ifc/`      — deterministic information flow control: per-session taint state machine (`trusted → untrusted`, one-way) & taint provenance schemas
  - `src/broker/`   — zero standing secrets: OAuth 2.1 scoped token broker (client credentials, RFC 8693), AES-256-GCM vault, PKCE helpers
  - `src/a2a/`      — Agent-to-Agent protocol gateway: Agent Card pinning & poisoning check, pure peer/skill/taint authorizer, signed `X-GateZero-Taint` propagation, `node:http` JSON-RPC proxy (spend, approval, audit, scrubbing, receipts)
  - `src/compliance/` — AIUC-1 / DORA / SOC 2 evidence pack: deterministic control evaluator over policy + verified audit/receipts, Ed25519-signed bundle & offline verifier, Markdown report (counts and hashes only, never arguments or secrets)
- Unit tests with **Vitest** for every module; security-relevant behavior (fail-closed
  paths, hash-chain verification, approval mismatch/expiry, redaction) must have
  explicit tests in `tests/`.
- No new runtime dependencies without a clear justification.

## Commands

- `npm run build`      — type-check and compile to `dist/`
- `npm run typecheck`  — type-check only
- `npm test`           — run the Vitest suite once
- `npm run test:watch` — run Vitest in watch mode
