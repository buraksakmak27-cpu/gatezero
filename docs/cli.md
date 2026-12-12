# CLI reference

[← GateZero README](../README.md) · [All docs](README.md)

Generated from `gatezero --help` and the per-command help (`gatezero <command> --help`). From a clone, use `node dist/cli.js` in place of `gatezero`.

## Capabilities by command

| Capability | Commands |
|---|---|
| Deterministic policy engine + starter policies (GitHub, filesystem, Postgres) | `gatezero run`, `gatezero serve` |
| Ed25519-signed audit logs, signed checkpoints, offline proof bundles | `keygen`, `checkpoint`, `verify-audit`, `export-proof`, `verify-proof` |
| Portable, signed action receipts for every executed call | `verify-receipt` |
| Two-sided trust network: counterparties verify agent requests (PoP, revocation, spend mandates) | `import … from "gatezero-core/verify"`, `npm run demo:network` |
| Deterministic information flow control: structural prompt-injection isolation (session taint tracking) | `untrusted_source` / `requires_trusted_context` rules, `npm run demo:isolation` |
| Verifiable accountability: policy-bound receipts, compensating rollback (exactly once), signed remediation claims | `rollback`, `claim`, `verify-reversal`, `verify-claim`, `npm run demo:accountability` |
| Hard budget envelopes and delegated spend mandates (integer minor units, two-phase reservation) | `budget:` policy block, `GET /budget`, console readout |
| Multi-agent delegation chains with strict scope narrowing | `token mint`, `token delegate`, `token verify` |
| Blast-radius circuit breaker, rate limits, global kill-switch | `kill-switch status / trip / reset` |
| Zero-config local MCP security scanner (secrets, taint combos, unpinned packages, unbounded tools) | `scan` (`npx gatezero-core scan`), `scan --fix`, `scan --probe` |
| Tool schema pinning & rug-pull / tool-poisoning protection | `schema_pinning:` policy block, `pin` |
| Zero standing secrets: OAuth 2.1 scoped token broker (client credentials, RFC 8693 token exchange) + encrypted local vault | `broker:` policy block, `broker_auth` rules, `vault set / list / remove` |
| Ed25519-signed AIUC-1 / EU DORA / SOC 2 evidence bundle with offline verifier | `compliance export / verify` |
| Agent-to-Agent (A2A) protocol gateway: peer/skill allowlist, Agent Card pinning + poisoning check, cross-agent taint, spend caps, receipts | `a2a:` policy block, `a2a run`, `a2a pin` |
| Local stdio process isolation: strict env, confined cwd, output caps, call deadlines with process-tree kill, optional bwrap / sandbox-exec | `isolation:` block on stdio servers |
| Draft policy generator from observed tool names | `learn` |
| One-click approvals: local web console + signed Slack buttons | `run` / `serve` with `--slack-*` flags |
| stdio and Streamable HTTP, both towards the agent and towards the server | `run` (stdio), `serve` (HTTP), `transport: http` in the policy |

## `gatezero --help`

```
GateZero Core 0.3.1 - deterministic MCP authorization gateway

Usage:
  gatezero run --policy <path> --server <serverId> [--approval-port <port>]
               [--approval-token-env <ENV>] [--webhook-url <url>]
               [--slack-webhook-env <ENV>] [--slack-signing-secret-env <ENV>]
               [--signing-key-env <ENV> | --signing-key-file <path>]
               [--delegation-root-key <root.pub>]...
  gatezero serve --policy <path> --server <serverId> --port <port> --auth-token-env <ENV>
               [--host 127.0.0.1] [...all gatezero run options]
               MCP over Streamable HTTP at http://<host>:<port>/mcp (Bearer auth)
  gatezero keygen --out-dir <dir> [--force]
  gatezero verify-audit --file <path> [--public-key <path>] [--require-signatures]
               [--checkpoint <path>] [--expected-last-hash <hex>]
  gatezero checkpoint --file <path> (--signing-key-env <ENV> | --signing-key-file <path>)
               [--out <path>]
  gatezero export-proof --file <path> --out <path> [--public-key <path>]
               [--checkpoint <path>]
  gatezero verify-proof --bundle <path> [--public-key <path>] [--key-id <id>]
  gatezero verify-receipt --file <receipt.json> --public-key <pub.pem> [--args-json <json>]
  gatezero rollback --receipt <receipt.json> --public-key <pub.pem> --policy <path> --server <id>
               (--signing-key-env <ENV> | --signing-key-file <path>) --actor <name> --reason <text>
               --ledger-dir <dir> [--audit-log <path>] [--out <reversal.json>]
  gatezero claim --receipt <receipt.json> --public-key <pub.pem>
               (--signing-key-env <ENV> | --signing-key-file <path>) --claimant <name>
               --kind <irreversible_action|compensation_failed|dispute> --reason <text>
               [--amount-minor <n> --currency <CUR>] [--reversal <reversal.json>] [--out <claim.json>]
  gatezero verify-reversal --file <reversal.json> --public-key <pub.pem> [--receipt <receipt.json>]
  gatezero verify-claim --file <claim.json> --public-key <pub.pem> [--receipt-public-key <pub.pem>]
  gatezero token mint --signing-key <root.key> --principal <id> --subject <agent>
               --subject-key <agent.pub> --servers <a,b> --tools <x,y>
               (--ttl <seconds> | --expires-at <iso>) [--max-depth <n>] [--out <chain.json>]
  gatezero token delegate --chain <chain.json> --signing-key <issuer.key> --subject <agent>
               --subject-key <agent.pub> --servers <a,b> --tools <x,y>
               [--ttl <seconds> | --expires-at <iso>] [--max-depth <n>] [--out <chain.json>]
  gatezero token verify --chain <chain.json> --delegation-root-key <root.pub>...
               --server <id> --tool <name>
  gatezero kill-switch status --url <url> [--token-env <ENV>]
  gatezero kill-switch trip --reason <text> --actor <name> --url <url> [--token-env <ENV>]
  gatezero kill-switch reset --actor <name> --url <url> [--token-env <ENV>]
  gatezero learn --server <serverId> --out <policy.yaml> [--force] [--passthrough]
               [--credential-env <ENV>]... -- <command> [args...]
  gatezero approve list --url <url> [--token-env <ENV>]
  gatezero approve decide <id> (--allow | --deny) --approver <name> --url <url>
               [--token-env <ENV>] [--comment <text>]
  gatezero scan [path] [--config <file>]... [--json] [--strict] [--probe]
               [--fix [--out-dir <dir>] [--force]]
               Read-only security scan of local MCP client configs (see gatezero scan --help)
  gatezero pin --policy <path> --server <id> [--update]
  gatezero pin --server <id> [--credential-env <ENV>]... -- <command> [args...]
               Print (or write) exact sha256 tool schema pins for a downstream server
  gatezero vault set <name> [--from-env <VAR>] [--vault <path>] [--passphrase-env <ENV>]
  gatezero vault list | remove <name> [--vault <path>] [--passphrase-env <ENV>]
               Encrypted local secret vault (AES-256-GCM + scrypt, default ~/.gatezero/vault.enc).
               The value is read from stdin (or --from-env) and never printed. Passphrase from
               GATEZERO_VAULT_PASSPHRASE; reference secrets as { from: vault, name: <name> }.
  gatezero compliance export --policy <path> [--audit <audit.jsonl>] [--receipts <dir>]
               [--key <private.pem> | --key-env <ENV>] [--public-key <pub.pem>]
               [--framework all|aiuc-1,dora,soc2] [--out <bundle.json>] [--markdown <report.md>] [--strict]
               Ed25519-signed AIUC-1 / EU DORA / SOC 2 evidence bundle (technical controls only)
  gatezero compliance verify <bundle.json> [--public-key <pub.pem>] [--allow-unsigned]
  gatezero a2a run --policy <path> [--port <n>] [--host 127.0.0.1]
               [--signing-key-env <ENV> | --signing-key-file <path>] [--approval-token-env <ENV>] [--approval-port <n>]
               Agent-to-Agent (A2A) gateway: POST /a2a/<peerId> JSON-RPC is authorized, card-pinned,
               taint-checked, metered, scrubbed, audited and receipted (see gatezero a2a --help)
  gatezero a2a pin <agent-url> [--update --policy <path> --peer <id>]
               Print (or write) the sha256 card_pin of an A2A Agent Card after a poisoning check

The approval token is read from --token-env / --approval-token-env
(default GATEZERO_APPROVAL_TOKEN).
```

## `gatezero scan --help`

```
gatezero scan - read-only security scanner for local MCP client configs

Usage:
  npx gatezero-core scan [path] [options]

  With no path, scans the current directory (.mcp.json, .cursor/mcp.json,
  .vscode/mcp.json) and the user-level configs of Claude Desktop, Claude Code,
  Cursor and Windsurf. A path may be a config file or a project directory.

Options:
  --config <file>     Scan this config file (repeatable; disables auto-discovery)
  --json              Machine-readable JSON report on stdout
  --strict            Exit with code 1 if any CRITICAL or HIGH finding is reported
  --probe             Start each stdio server, read its tools/list (no tool is ever
                      called), detect tool poisoning and print exact schema pins.
                      EXECUTES the configured commands: off by default.
  --probe-timeout <ms>  Per-server probe timeout (default 20000)
  --fix               Write gatezero-policy.yaml (fail-closed policy for the discovered
                      servers) and mcp.gatezero.json (the same servers wrapped by
                      gatezero run). Never modifies your existing configs.
  --out-dir <dir>     Where --fix writes its files (default: current directory)
  --force             Let --fix overwrite its own output files
  -h, --help          Show this help

Checks: PLAINTEXT_SECRET_IN_CONFIG, UNPINNED_SUPPLY_CHAIN, LETHAL_TAINT_COMBO,
UNBOUNDED_PRIVILEGED_TOOL (+ TOOL_POISONING_DETECTED with --probe).
Secret values are never printed (masked as sk-***, [REDACTED]).
```

## `gatezero pin --help`

```
gatezero pin - exact sha256 tool schema pins for a downstream MCP server

  gatezero pin --policy <path> --server <id> [--update] [--timeout <ms>]
      Start the server as configured in the policy, read tools/list and print its pins
      (--update writes them to servers.<id>.schema_pins, keeping comments).
  gatezero pin --server <id> [--credential-env <ENV>]... [--timeout <ms>] -- <command> [args...]
      Pin any server command without a policy.

A pin is the SHA-256 of the tool's canonical {name, description, inputSchema}.
Tools whose definitions hide instructions (TOOL_POISONING_DETECTED) are never pinned
and make the command exit 1.
```

## `gatezero a2a --help`

```
gatezero a2a - Agent-to-Agent (A2A) protocol gateway

  gatezero a2a run --policy <path> [--port <n>] [--host 127.0.0.1]
               [--signing-key-env <ENV> | --signing-key-file <path>]
               [--approval-token-env <ENV>] [--approval-port <n>]
      Local agents send A2A JSON-RPC (message/send, tasks/send, tasks/get, tasks/cancel) to
      POST http://<host>:<port>/a2a/<peerId>   (optional headers: X-GateZero-Session, X-GateZero-Approval)
      GET  http://<host>:<port>/a2a/<peerId>/.well-known/agent.json  returns the VERIFIED Agent Card.
      Every task: peer/skill allowlist, Agent Card pin + poisoning check, session taint (IFC),
      spend cap, approval, audit, broker credentials, response scrubbing, signed ActionReceipt
      (X-GateZero-Receipt) and a signed X-GateZero-Taint header to the peer.

  gatezero a2a pin <agent-url> [--update --policy <path> --peer <id>]
      Fetch <origin>/.well-known/agent.json, screen it for hidden instructions and print its
      sha256 card_pin (or write it to a2a.peers.<id>.card_pin).
```

## `gatezero compliance --help`

```
gatezero compliance - Ed25519-signed AIUC-1 / EU DORA / SOC 2 evidence pack

  gatezero compliance export --policy <path> [--audit <audit.jsonl>] [--receipts <dir>]
               [--key <private.pem> | --key-env <ENV>] [--public-key <pub.pem>]
               [--framework all|aiuc-1,dora,soc2] [--out <bundle.json>] [--markdown <report.md>] [--strict]
  gatezero compliance verify <bundle.json> [--public-key <pub.pem>] [--allow-unsigned]

Evidences technical runtime controls only; it is not a certification.
```
