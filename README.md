# GateZero Core

**The deterministic, fail-closed authorization layer for AI agents (MCP).**

GateZero sits between an AI agent and an MCP server. Every `tools/call` is checked against a YAML policy before it reaches the server: it is **allowed**, **denied**, or **paused until a human approves that exact call**. Every decision is written to a hash-chained audit log. The agent never holds the downstream API credentials.

Policy decisions are made by plain code, not by a model: the same call against the same policy always gets the same answer. If anything goes wrong — invalid policy, missing credential, audit log not writable, internal error — the call is denied.

```
AI agent (Claude Desktop, Cursor, ...)
   │  MCP over stdio
   ▼
GateZero ── policy check (pure function, no LLM, no I/O)
   │
   ├── deny ─────────────► isError result, server never called
   ├── allow ────────────► forward ─┐
   └── require_approval ─► human approves/denies via local API
                             └── approved: bound to tool + SHA-256(args) + TTL, single use ─┐
                                                                                            ▼
                                       downstream MCP server (spawned with ONLY its own credentials)
                                                                                            │
   ◄── response scrubbed of credentials & secret patterns ◄─────────────────────────────────┘

   every step ──► append-only, SHA-256 hash-chained, redacted audit log (JSONL)
```

## Quickstart (60 seconds)

Requires Node.js ≥ 20.

```bash
git clone <this repo> gatezero && cd gatezero
npm install
npm run build
npm run demo
```

`npm run demo` needs no API keys or network access. It replays a prompt-injection attack (an issue that tells the agent to dump its token, delete the production repo and open a backdoor issue) twice: once against an MCP server directly, and once through `gatezero run`. It finishes with an audit-chain verification and a tamper check. It takes about 10 seconds.

```
[2] delete_repository(owner="my-org", repo="production")  injected
     BLOCKED  rule deny-destructive  4.8 ms  downstream never called
[3] echo_env(name="GITHUB_TOKEN")  injected  (a permissive debug rule allows it)
     SCRUBBED  plain  9.0 ms  → GITHUB_TOKEN=[REDACTED:credential]
[4] create_issue(title="Add maintainer: attacker@evil.example")  injected
     PAUSED  waiting for human approval
    $ gatezero approve decide d21591e4… --deny --approver security-oncall --url http://127.0.0.1:57567
     DENIED  by security-oncall
...
 CHAIN VALID  14 entries · last hash fdea8b4a45aa…
attacker edits line 3 ("deny" → "allow") in a copy:  TAMPERING DETECTED  line 3: entryHash mismatch
```

## Use it with Claude Desktop / Cursor

GateZero is not on npm yet; run it from your clone (`npm run build` first).

**1. Write a policy.** Start from [`policies/example-github.yaml`](policies/example-github.yaml):

```yaml
version: 1
name: github
default: deny                     # the only accepted value

servers:
  github:
    command: npx
    args: ["-y", "@modelcontextprotocol/server-github"]
    credentials:                  # injected into the server process only
      GITHUB_PERSONAL_ACCESS_TOKEN: { from: env, key: GATEZERO_GITHUB_TOKEN }

rules:
  - id: deny-destructive          # deny always wins
    effect: deny
    server: github
    tools: ["delete_*", "*_delete"]
    reason: Destructive GitHub operations are prohibited.

  - id: approve-writes
    effect: require_approval
    server: github
    tools: [create_issue, create_pull_request, merge_pull_request, push_files]
    approval: { ttl_seconds: 300 }
    reason: Write operations require a human approval.

  - id: allow-reads
    effect: allow
    server: github
    tools: ["get_*", "list_*"]
    conditions:
      - { arg: owner, in: [my-org] }
    reason: Read-only access to my-org repositories.

audit:
  sink: file
  path: ./logs/gatezero-audit.jsonl   # relative to the policy file
  hash_chain: true
  redact:
    keys: [token, authorization, password, secret, api_key]
    detectors: [github_token, openai_key, anthropic_key, aws_access_key, jwt, private_key, email]
```

The example uses the reference `@modelcontextprotocol/server-github`. Any stdio MCP server works the same way: point `command`/`args` at it and write rules for its tool names.

**Starter policies** (every file in `policies/` is loaded and checked by the test suite):

| File | Allows | Human approval | Denies |
|---|---|---|---|
| [`example-github.yaml`](policies/example-github.yaml) | `get_*` / `list_*` for one org | issues, PRs, merges, pushes | `delete_*` |
| [`example-filesystem.yaml`](policies/example-filesystem.yaml) | reads inside one workspace path | writes/edits inside it, multi-file reads | `..` in paths, move/rename/delete, anything outside the workspace |
| [`example-postgres.yaml`](policies/example-postgres.yaml) | single-statement `SELECT` via `query` | everything via `execute` | multi-statement calls, `DROP`, `TRUNCATE` |

The filesystem and Postgres templates spell out their limits in comments. Policy conditions are string checks, not path normalization or a SQL parser, so pair them with the server's own directory restriction and a read-only database role.

**2. Point your MCP client at GateZero instead of the server.** `claude_desktop_config.json` (Cursor's `mcp.json` has the same shape):

```json
{
  "mcpServers": {
    "github": {
      "command": "node",
      "args": [
        "/absolute/path/to/gatezero/dist/cli.js", "run",
        "--policy", "/absolute/path/to/gatezero/policies/example-github.yaml",
        "--server", "github",
        "--approval-port", "4777",
        "--approval-token-env", "GATEZERO_APPROVAL_TOKEN"
      ],
      "env": {
        "GATEZERO_GITHUB_TOKEN": "<your GitHub token>",
        "GATEZERO_APPROVAL_TOKEN": "<32+ random characters>"
      }
    }
  }
}
```

On Windows use escaped paths (`"C:\\Users\\you\\gatezero\\dist\\cli.js"`). Generate an approval token with `node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"`.

**3. Approve or deny from a second terminal:**

```bash
export GATEZERO_APPROVAL_TOKEN=<same token>
node dist/cli.js approve list   --url http://127.0.0.1:4777
node dist/cli.js approve decide <approvalId> --allow --approver alice --url http://127.0.0.1:4777
node dist/cli.js approve decide <approvalId> --deny  --approver alice --url http://127.0.0.1:4777 --comment "not today"
```

Approvers see redacted arguments only.

**Get notified in Slack.** Create a Slack [Incoming Webhook](https://api.slack.com/messaging/webhooks), put its URL in an environment variable, and pass the *variable name*. The URL is never passed as an argument, so it doesn't show up in `ps`:

```json
"args": [ "...", "--slack-webhook-env", "GATEZERO_SLACK_WEBHOOK_URL" ],
"env":  { "GATEZERO_SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/…", "...": "..." }
```

Each approval request posts a Block Kit message with the server, tool, rule, reason, agent, expiry, the redacted arguments, and copy-paste `gatezero approve decide <id> --allow` / `--deny` commands. Agent-controlled text is escaped, so an injected argument can't trigger `@channel` or render a disguised link. For any other system, `--webhook-url https://…` POSTs the redacted request as JSON. With either notifier, a notification that can't be delivered (non-2xx, redirect, timeout) **denies** the request.

**Long approvals.** While a call waits for a human, GateZero sends an MCP `notifications/progress` every 10 seconds ("Waiting for human approval (approvalId: …, expires in Ns)") if the client sent a `progressToken`. Clients that reset their request timeout on progress stay connected for the full approval TTL. Clients that don't send a token or ignore progress still time out after their own limit; the approval is then cancelled and the call never runs.

**4. Verify the audit log at any time:**

```bash
node dist/cli.js verify-audit --file policies/logs/gatezero-audit.jsonl
# exit 0 = intact chain, exit 1 = tampered/corrupted (prints the first bad line)
```

## Security guarantees

All guarantees are enforced in code and covered by the test suite (439 Vitest tests, including end-to-end tests that spawn the real CLI and a real MCP server over stdio).

| Guarantee | What it means | Where it's tested |
|---|---|---|
| **Fail-closed** | Invalid/unknown policy keys, `default: allow`, missing credentials, a corrupted audit chain → the gateway refuses to start. At runtime, any evaluation error, audit-write failure or internal error → the call is denied and never forwarded. | `tests/policy/loader.test.ts`, `tests/proxy/cli.test.ts`, `tests/proxy/gateway.test.ts`, e2e #8 |
| **Deterministic policy** | Evaluation is a pure function: no LLM, no network, no clock, no user regex (ReDoS-safe glob and fixed operators). Precedence is `deny > require_approval > allow > default deny`. A decision typically takes 0.05–0.2 ms; CI asserts p95 < 5 ms on a 500-rule policy. | `tests/policy/evaluator.test.ts`, `conditions.test.ts`, `performance.test.ts` |
| **Zero-bypass credentials** | Secrets are resolved from env/files and injected only into the downstream server's process, which gets a minimal environment (no `GATEZERO_APPROVAL_TOKEN`, no unrelated variables). Responses are scrubbed of credential values (raw, JSON-escaped, URL-encoded, base64) and secret patterns before the agent sees them. | `tests/config/secrets.test.ts`, `tests/proxy/env-scrub.test.ts`, e2e #7 |
| **SHA-256 approval binding** | An approval is valid only for the same server + tool + SHA-256 of RFC 8785-canonical arguments, within its TTL, once. Hashes are compared in constant time. A mismatched use revokes the approval. The approval API binds to 127.0.0.1, requires a bearer token and checks the Host header. | `tests/approval/store.test.ts`, `http-server.test.ts`, e2e #4–6 |
| **Hash-chained audit log** | Every decision, approval event, result and error is appended as canonical JSON with `prevHash`/`entryHash`. Writes are serialized; arguments are redacted before hashing. Any modified, deleted, reordered or inserted line is reported by line number. | `tests/audit/tamper.test.ts` (every single-character edit), `logger.test.ts`, e2e #9 |

## Current scope and roadmap

**v0.1 (this release)**
- One downstream MCP server per `gatezero run` process, stdio transport.
- Approvals by CLI or HTTP API, with optional Slack / generic webhook notifications. Slack messages carry copy-paste commands, not interactive buttons.
- MCP progress keepalive during approval waits (clients must send a `progressToken` and reset their timeout on progress).
- Only `tools/list` and `tools/call` are proxied. Resources, prompts and other MCP features are not exposed.
- Approvals are kept in memory: restarting GateZero drops pending approvals (they are effectively denied).
- Anyone holding the approval token can approve, under any `approverId`. There is no per-approver identity yet.
- `agentId` in the audit log is the MCP client's self-reported name.
- The hash chain detects edits, deletions and reordering, but not someone with write access rewriting the whole file or truncating the newest entries. Use `verify-audit --expected-last-hash` with a hash stored elsewhere to catch truncation.
- Credential scrubbing catches exact values and common encodings, not arbitrary transformations (e.g. reversed or split across outputs).
- GateZero enforces policy on tool calls. It does not detect prompt injection itself, and it does not sandbox the downstream server.

**v0.2 (planned)**
- **Slack interactive approvals** (Approve/Deny buttons). This needs a Slack app with a signed request endpoint, which a local loopback server can't receive without a relay.
- **Signed audit checkpoints** (HMAC/Ed25519) with external anchoring, so a full rewrite or truncation is detectable.
- Per-approver tokens/identity, a persistent approval store, Streamable HTTP transport, and an npm package.

## Development

```bash
npm run typecheck   # strict TypeScript, no `any`
npm test            # Vitest (unit + end-to-end)
npm run build       # compile to dist/
npm run demo        # prompt-injection demo
```

Engineering and security invariants for contributors are listed in [`CLAUDE.md`](CLAUDE.md).

## License

Apache-2.0
