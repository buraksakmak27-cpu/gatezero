# Delegation chains, circuit breaker and kill-switch

[← GateZero README](../README.md) · [All docs](README.md)

## Delegation chains (multi-agent)

A human or orchestrator mints a root grant for an agent; that agent can delegate a **narrower** grant to a sub-agent, and so on (max depth 5). Each hop:
- is signed by the previous subject's Ed25519 key;
- can only narrow servers, tools, expiry and depth.

```bash
node dist/cli.js token mint --signing-key root.key --principal alice@example.com --subject planner \
  --subject-key planner.pub --servers github --tools "get_*,create_issue" --ttl 3600 --out chain.json
node dist/cli.js token delegate --chain chain.json --signing-key planner.key --subject coder \
  --subject-key coder.pub --servers github --tools "get_*" --ttl 600 --out chain.json
node dist/cli.js token verify --chain chain.json --delegation-root-key root.pub --server github --tool get_repo
```

The agent sends the chain in `_meta.gatezero.delegation`. Start the gateway with `--delegation-root-key root.pub`; set `require_delegation: true` on a server to make a chain mandatory. A valid chain records the root principal and the full chain path in the audit log. **It never overrides a policy `deny` or skips `require_approval`.**

## Circuit breaker and kill-switch

```yaml
limits:
  max_calls_per_minute: 60
  max_consecutive_denies: 5        # trips the breaker: stays tripped until reset
  cooldown_seconds: 0              # 0 / omitted = manual reset only (fail-closed)
  tool_limits:
    - { tools: ["create_*"], max_calls: 10, window_seconds: 3600 }
```

- **Ordering:** limits are checked before anything is forwarded, atomically under concurrency.
- **Auto-trip:** repeated denies (probing, runaway loops) trip the breaker.
- **Manual kill-switch:** the console, the CLI or `POST /kill-switch/trip` freezes every agent call and immediately denies all pending approvals.

```bash
node dist/cli.js kill-switch trip --reason "agent misbehaving" --actor alice --url http://127.0.0.1:4777
node dist/cli.js kill-switch reset --actor alice --url http://127.0.0.1:4777
```
