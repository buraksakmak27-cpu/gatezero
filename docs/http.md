# Streamable HTTP

[← GateZero README](../README.md) · [All docs](README.md)

**Expose GateZero over HTTP** (for remote agents, or several agents sharing one gateway):

```bash
export GATEZERO_MCP_TOKEN=$(node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))")
node dist/cli.js serve --policy policies/example-github.yaml --server github \
  --port 8080 --auth-token-env GATEZERO_MCP_TOKEN --approval-token-env GATEZERO_APPROVAL_TOKEN
# MCP endpoint: http://127.0.0.1:8080/mcp   (Authorization: Bearer $GATEZERO_MCP_TOKEN)
```

`serve` accepts every `run` option and runs the **same** `Gateway` (breaker → delegation → policy → audit → approval → scrubbing). All HTTP sessions share one instance, so limits, the kill-switch and consecutive-deny tracking apply across agents.

- **Bearer token:** required on every request. It must be at least 32 characters, is compared in constant time, and must differ from the approval token.
- **Bind address:** `127.0.0.1` by default, with a `Host` check against DNS rebinding. `--host 0.0.0.0` (or any non-loopback address) prints a warning. Put a TLS-terminating reverse proxy in front: `serve` itself speaks plain HTTP.
- **Limits:** a 1 MiB body cap, header and request-receive timeouts, at most 64 concurrent sessions, and idle sessions closed after 30 minutes.

**Remote downstream servers.** Set `transport: http` on a server (omitting `transport` keeps the stdio default, so v0.1 policies are unchanged):

```yaml
servers:
  remote-github:
    transport: http
    url: https://mcp.example.com/mcp        # https only; http:// only for 127.0.0.1 / [::1] / localhost
    headers:
      Authorization: { from: env, key: REMOTE_MCP_TOKEN, prefix: "Bearer " }   # resolved at startup
      X-Team: platform                                                          # static, non-secret
```

- **Credential headers** (`Authorization`, `Cookie`, anything with `token`, `key`, `secret`, `auth`, …) must use a `{ from: env | file }` reference; inline values are rejected by the schema.
- **Header hygiene:** CR/LF in names or values, transport-controlled headers (`Host`, `Mcp-Session-Id`, …) and credentials or fragments in the URL are rejected.
- **No leaking:** redirects to another origin are not followed. Injected secret values are scrubbed from results *and* from error messages.
