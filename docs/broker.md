# Zero Standing Secrets: OAuth 2.1 Token Broker & Encrypted Vault

[← GateZero README](../README.md) · [All docs](README.md)

Static API keys in `.mcp.json` are the most common finding of `gatezero scan`. GateZero can hold no long-lived key anywhere an agent or a downstream process can reach:

```bash
printf %s "$STRIPE_KEY" | gatezero vault set stripe   # AES-256-GCM + scrypt, ~/.gatezero/vault.enc
gatezero vault list                                     # names only, never values
```

```yaml
broker:
  providers:
    github:
      type: oauth2
      token_url: https://auth.example.com/oauth/token
      client_id: gatezero-agent
      client_secret_ref: { from: vault, name: github-client }   # never inline
      grant_type: client_credentials        # or token_exchange (RFC 8693, subject_token_ref)
      allowed_scopes: [repo:read, issues:write]                # hard ceiling
      max_ttl_seconds: 300
    payments:
      type: ephemeral_secret
      source: { from: vault, name: stripe } # or { from: host_env, name: STRIPE } -> GATEZERO_SECRET_STRIPE
servers:
  github: { transport: http, url: https://mcp.example.com/mcp }
  stripe:
    command: npx
    args: ["-y", "@stripe/mcp@0.2.4"]
    credentials: { STRIPE_SECRET_KEY: { from: broker, provider: payments } }
rules:
  - id: comment
    effect: require_approval
    server: github
    tools: [add_issue_comment]
    approval: { ttl_seconds: 300 }
    reason: Comments need a human
    broker_auth: { provider: github, scopes: [issues:write], inject_as: header }   # or arg; single_use: true
```

- The token is obtained **after** the call is authorized, narrowed to the rule's scopes (a scope outside `allowed_scopes` is rejected at load time and at runtime: `BROKER_SCOPE_DENIED`; a server that grants more than requested is refused too), cached for at most `max_ttl_seconds` per (provider, scopes, subject), and injected into that one call as an HTTP header or a tool argument.
- It is registered with the scrubber before the call goes out: if the server echoes it, the agent sees `[REDACTED:broker_token]`. The audit log records `broker_token_issued` / `broker_scope_denied` / `broker_taint_revoked` with the token's SHA-256 fingerprint, provider, scopes and TTL, never the token.
- When a session is tainted by untrusted data, its cached tokens are evicted (and revoked at `revocation_url`, RFC 7009), and it gets no further credentials (`BROKER_TAINTED_SESSION`) unless the binding says `allow_tainted_session: true` or a human declassified the call; those tokens are single-use.
- `GATEZERO_*` variables (vault passphrase, `GATEZERO_SECRET_*`) are host-only: they are stripped from every downstream process environment. PKCE (S256, RFC 7636) helpers are in `src/broker/pkce.ts` for interactive flows.
