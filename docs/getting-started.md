# Getting started

[← GateZero README](../README.md) · [All docs](README.md)

## Quickstart (60 seconds)

Requires Node.js ≥ 20.

```bash
git clone https://github.com/gatezero-hq/gatezero.git && cd gatezero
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

## Use it with Claude Desktop / Cursor (stdio)

From a clone, run `npm run build` first and use `node dist/cli.js` wherever this guide says `gatezero` (or `npx gatezero-core` from npm).

**1. Write a policy.** Start from [`policies/example-github.yaml`](../policies/example-github.yaml):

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

The example uses the reference `@modelcontextprotocol/server-github`. Any stdio MCP server works the same way: point `command`/`args` at it and write rules for its tool names. For a remote server, see [Streamable HTTP](http.md). You can also generate a first draft with [`gatezero learn`](learn.md).

**Starter policies** (every file in `policies/` is loaded and checked by the test suite):

| File | Allows | Human approval | Denies |
|---|---|---|---|
| [`example-github.yaml`](../policies/example-github.yaml) | `get_*` / `list_*` for one org | issues, PRs, merges, pushes | `delete_*` |
| [`example-filesystem.yaml`](../policies/example-filesystem.yaml) | reads inside one workspace path | writes/edits inside it, multi-file reads | `..` in paths, move/rename/delete, anything outside the workspace |
| [`example-postgres.yaml`](../policies/example-postgres.yaml) | single-statement `SELECT` via `query` | everything via `execute` | multi-statement calls, `DROP`, `TRUNCATE` |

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

On Windows use escaped paths (`"C:\\Users\\you\\gatezero\\dist\\cli.js"`). Generate a token with `node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"`.

**3. Approve or deny** from the web console at `http://127.0.0.1:4777/`, from Slack, or from the CLI (see [Approving calls](approvals.md)).

**4. Verify the audit log at any time:**

```bash
node dist/cli.js verify-audit --file policies/logs/gatezero-audit.jsonl
# exit 0 = intact chain, exit 1 = tampered/corrupted (prints the first bad line)
```
