# Generating a draft policy (`gatezero learn`)

[← GateZero README](../README.md) · [All docs](README.md)

```bash
node dist/cli.js learn --server github --out github.yaml --credential-env GITHUB_PERSONAL_ACCESS_TOKEN \
  -- npx -y @modelcontextprotocol/server-github
```

Point your MCP client at this command. Learn mode is **observe-only by default**: it proxies `tools/list` and records the tool names, but **denies every `tools/call`** (the requested name is still recorded).

On exit it writes a conservative, schema-validated draft:
- destructive names → `deny`;
- read-only names → `allow`;
- everything else → `require_approval`;
- `default: deny` plus starter limits.

Only tool **names** are recorded, never argument values. `--passthrough` forwards calls without any policy, for development only, and prints a warning banner. Learn mode is never part of `run` or `serve`. Always review the draft before use.
