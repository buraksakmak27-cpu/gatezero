# 3-second check: `npx gatezero-core scan`

[← GateZero README](../README.md) · [All docs](README.md)

Find out what your AI agents can reach right now. No install, no config, no network:

```bash
npx gatezero-core scan
```

It reads (never modifies, never executes) the MCP configs of Claude Desktop, Claude Code, Cursor, VS Code and Windsurf on Windows, macOS and Linux, plus `.mcp.json` / `.cursor/mcp.json` / `.vscode/mcp.json` in the current directory, and reports:

| Finding | Severity | What it means |
|---|---|---|
| `PLAINTEXT_SECRET_IN_CONFIG` | CRITICAL | API keys / tokens / DB passwords sitting in `env`, `args`, headers or URLs (printed masked: `sk-***`, `[REDACTED]`) |
| `LETHAL_TAINT_COMBO` | CRITICAL | An untrusted-input server (fetch, browser, email, Slack, GitHub...) next to an unguarded privileged one (filesystem, shell, database, payments...) |
| `UNPINNED_SUPPLY_CHAIN` | HIGH / MEDIUM | `npx -y pkg` / `uvx pkg` without an exact version (the next release runs with your keys), or tool definitions nobody pins |
| `UNBOUNDED_PRIVILEGED_TOOL` | HIGH | Payment, database, shell or filesystem servers with no spend mandate or approval layer |
| `TOOL_POISONING_DETECTED` | CRITICAL | (`--probe` only) a tool description hides instructions for the model |

```
 CRITICAL  PLAINTEXT_SECRET_IN_CONFIG  ~/.cursor/mcp.json › github
           env.GITHUB_PERSONAL_ACCESS_TOKEN holds a plaintext GitHub token (ghp_***)
 CRITICAL  LETHAL_TAINT_COMBO          ~/.cursor/mcp.json › fetch + filesystem
           Untrusted input fetch (fetch) can steer privileged filesystem (filesystem): ...

  Summary:  2 CRITICAL   3 HIGH   1 MEDIUM
  → Run "npx gatezero-core scan --fix" to generate a fail-closed policy
```

- `--fix` writes `gatezero-policy.yaml` (default deny, destructive tools denied, writes behind approval, untrusted sources tainting the session, schema pinning on) and `mcp.gatezero.json` (the same servers wrapped by `gatezero run`) next to you. Your IDE config is never touched, existing files are never overwritten, and no secret value is copied.
- `--json` for machine-readable output, `--strict` to exit 1 on any CRITICAL/HIGH finding (CI).
- `--probe` (opt-in, it starts the configured servers) reads each server's `tools/list`, runs the tool-poisoning detector and prints exact `sha256:` schema pins. No tool is ever called.
- `gatezero scan path/to/mcp.json` or `--config <file>` scans a specific file.
