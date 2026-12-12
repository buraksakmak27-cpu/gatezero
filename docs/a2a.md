# Agent-to-Agent (A2A) Protocol Gateway

[← GateZero README](../README.md) · [All docs](README.md)

Agents increasingly delegate to *other agents* over the [A2A protocol](https://a2a-protocol.org) (JSON-RPC 2.0: `message/send`, `tasks/send`, `tasks/get`, `tasks/cancel`). `gatezero a2a run` puts the same deterministic, fail-closed enforcement in front of those calls:

```yaml
a2a:
  default: deny
  peers:
    travel:
      url: https://travel.example.com/a2a
      card_pin: "sha256:…"                 # gatezero a2a pin https://travel.example.com/a2a --update --policy p.yaml --peer travel
      allowed_skills: [book_flight, search_*]
      trust: untrusted                     # default: whatever it returns taints the session
      max_cost_cents: 500                  # tasks must declare metadata.cost_cents; also counted against `budget:`
      headers:
        X-Api-Key: { from: vault, name: travel-key }   # scrubbed from every response as [REDACTED:credential]
    ledger:
      url: https://ledger.example.com/a2a
      allowed_skills: ["*"]
      trust: trusted
      require_approval: true
      broker_auth: { provider: corp-idp, scopes: [ledger:write], inject_as: header }
```

```bash
gatezero a2a run --policy policy.yaml --port 8790 --signing-key-file gatezero.key
# local agent:  POST http://127.0.0.1:8790/a2a/travel   (A2A JSON-RPC; optional X-GateZero-Session / X-GateZero-Approval)
```

Every task goes through, in order (any failure is a JSON-RPC error `-32010` with a `CODE:` and nothing reaches the peer):
1. **Deterministic authorization:** unknown peer (`A2A_PEER_DENIED`), unproxied method (`A2A_METHOD_DENIED`), skill outside `allowed_skills` (`A2A_SKILL_DENIED`), tainted session to a peer without `allow_tainted_outbound` (`TAINT_VIOLATION`).
2. **Agent Card integrity:** `/.well-known/agent.json` is fetched (no redirects, bounded), screened with the tool-poisoning detectors (`A2A_CARD_POISONED`) and its canonical SHA-256 (name, url, version, capabilities, authentication, skills) compared in constant time with `card_pin` (`A2A_CARD_DRIFT`); failures are signed `a2a_integrity` audit entries. The requested skill must exist on the verified card.
3. **Spend:** per-peer `max_cost_cents` and the global `budget:` ledger (two-phase reserve/commit; released on peer error).
4. **Approval** (`require_approval`): bound to SHA-256 of the canonical task params, single use, TTL.
5. **Audit before dispatch** (write failure = deny), then broker / vault credentials and a signed **`X-GateZero-Taint`** header (Ed25519 statement of the session's integrity and taint labels: no data) so a GateZero-aware peer can keep enforcing IFC on the next hop (`verifyTaintHeader`).
6. **After the peer answers:** an untrusted peer taints the session (and revokes its cached broker tokens), the response is scrubbed of peer and broker credentials, and an Ed25519 **ActionReceipt** comes back in `X-GateZero-Receipt` (`tool: a2a/<method>/<skill>`).

A session (`X-GateZero-Session`) is shared IFC state: once a task to an untrusted peer has returned, `requires_trusted_context` MCP tools and other peers are blocked for it, exactly like an `untrusted_source` tool. The gateway binds to loopback only; it is the local agent's egress point, not an inbound server for remote agents.
