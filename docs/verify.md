# Two-Sided Trust Network (`gatezero-core/verify`)

[← GateZero README](../README.md) · [All docs](README.md)

GateZero controls what *your* agents may do. `gatezero-core/verify` lets the **other side** (a merchant, SaaS API or remote MCP server) check an incoming agent request, with no shared secrets and no account at the agent's company. It proves:

- **who initiated it:** company (`issuerDomain`) and human (`rootPrincipal`), through the Ed25519 delegation chain;
- **that the caller holds the leaf agent's private key:** every request carries a fresh Proof-of-Possession signature over method, full URL, body hash, timestamp and nonce, so a stolen chain is useless on its own;
- **that nothing is revoked:** the issuer's root key and every token id are checked against the issuer's registry;
- **that the spend mandate covers the transaction:** every `budget` on the chain must be in the same currency and at least the amount.

**Agent side** (one header per request):

```ts
const proof = createAgentProofHeader({ issuerDomain: "acme.example", delegationChain, leafPrivateKey, method: "POST", target: "https://api.cloudbank.example/v1/charge", body });
await fetch(url, { method: "POST", headers: { "X-GateZero-Proof": proof }, body });
```

**Counterparty side** (3 lines):

```ts
import { TrustRegistry, createGateZeroVerifier, verifyNodeHttpRequest, rejectUnverified } from "gatezero-core/verify";

const verifier = createGateZeroVerifier({ registry: new TrustRegistry({ discovery: { issuers: ["acme.example"] } }), server: "cloudbank" });
// in the handler:
const { result, body } = await verifyNodeHttpRequest(verifier, req, { origin: "https://api.cloudbank.example", tool: "charge", spend: (b) => priceOf(b) });
if (!result.ok) return rejectUnverified(res, result); // 401 / 403 with a machine-readable code
// result.identity -> { issuerDomain, rootPrincipal, agent, chainPath, budget, ... }
```

**Issuer side:** publish `https://<your-domain>/.well-known/gatezero-keys.json` (`createRegistryDocument`), listing active and revoked root keys and `revokedTokenIds`. Counterparties either **pin** the document (offline, for enterprise peering) or **discover** it over HTTPS.

| Check | Failure |
|---|---|
| Header present, ≤ 32 KiB, strict schema | 401 `MISSING_PROOF` / `INVALID_PROOF` |
| Issuer trusted and reachable; root key / tokens not revoked | 401 `UNKNOWN_ISSUER` / `ISSUER_UNAVAILABLE` / `KEY_REVOKED` / `TOKEN_REVOKED` |
| Chain verifies against the issuer's **active** root keys; scope covers `(server, tool)` | 401 `INVALID_DELEGATION` / 403 `SCOPE_DENIED` |
| PoP signed by the leaf key; same method, URL, body (constant-time); timestamp within ±60 s | 401 `POP_INVALID_SIGNATURE` / `POP_MISMATCH` / `POP_STALE` |
| Nonce never seen (bounded, TTL-pruned replay cache) | 401 `REPLAY_DETECTED` |
| Every spend mandate covers `amountMinor` + `currency` | 403 `SPEND_MANDATE_EXCEEDED` / `SPEND_MANDATE_MISSING` |

Discovery is fail-closed and SSRF-guarded:
- HTTPS only;
- redirects are refused;
- the addresses actually connected to are checked, so private, loopback, link-local and metadata ranges are blocked even after DNS rebinding;
- documents are capped at 64 KiB, with a timeout;
- a TTL cache sets the revocation latency (default 300 s);
- a stale document is never used when a refresh fails.

```bash
npm run demo:network   # Acme's agent vs CloudBank's API over real local HTTP: 5 requests in ~1.5 s
```

**Limits:**
- The verifier checks each request against the mandate. Cumulative totals across requests are the counterparty's own ledger.
- The replay cache is in memory per process. Run one verifier per service, or share nonce state yourself, if you scale out.
- The gateway's own `_meta.gatezero.delegation` path (agent → GateZero) still accepts bearer chains; Proof-of-Possession applies to agent → counterparty requests.
