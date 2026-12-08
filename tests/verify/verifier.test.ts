import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { sign } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { createRootDelegation, delegateToken, hashToken, type DelegationToken } from "../../src/delegation/index.js";
import { canonicalJson } from "../../src/utils/canonical.js";
import {
  MAX_PROOF_HEADER_BYTES,
  PROTOCOL_VERSION,
  ProofEnvelopeError,
  TrustRegistry,
  createAgentProofHeader,
  createGateZeroVerifier,
  createRegistryDocument,
  hashBody,
  parseAgentProofHeader,
  popSigningInput,
  rejectUnverified,
  verifyNodeHttpRequest,
  type GateZeroVerifier,
  type VerifyRequestInput,
} from "../../src/verify/index.js";
import { ATTACKER, CODER, NOW, PLANNER, ROOT, at, newKey } from "../delegation/helpers.js";
import type { SigningKey } from "../../src/audit/index.js";

const DOMAIN = "acme.example";
const TARGET = "https://api.cloudbank.example/v1/charge";
const BODY = JSON.stringify({ amount: 900, currency: "USD" });

/** user:alice -> planner-agent ($25/call, $100 total) -> coder-agent ($10/call, $40 total). */
function chain(): DelegationToken[] {
  const root = createRootDelegation(ROOT, {
    rootPrincipal: "user:alice",
    subject: "planner-agent",
    subjectPublicKeyPem: PLANNER.publicKeyPem,
    scope: { servers: ["cloudbank"], tools: ["charge", "refund"] },
    maxDepth: 2,
    ttlSeconds: 3600,
    now: NOW,
    budget: { currency: "USD", maxPerCallMinor: 2500, maxTotalMinor: 10_000 },
  });
  const leaf = delegateToken(root, PLANNER, {
    subject: "coder-agent",
    subjectPublicKeyPem: CODER.publicKeyPem,
    scope: { servers: ["cloudbank"], tools: ["charge"] },
    now: at(30),
    budget: { currency: "USD", maxPerCallMinor: 1000, maxTotalMinor: 4000 },
  });
  return [root, leaf];
}

const CHAIN = chain();
let clockNow = at(120);

function setup(options: { revokedTokenIds?: string[]; rootStatus?: "active" | "revoked"; maxPopAgeSeconds?: number; maxNonces?: number } = {}) {
  const registry = new TrustRegistry({
    pinned: [
      createRegistryDocument({
        issuerDomain: DOMAIN,
        keys: [{ publicKeyPem: ROOT.publicKeyPem, status: options.rootStatus ?? "active" }],
        ...(options.revokedTokenIds !== undefined ? { revokedTokenIds: options.revokedTokenIds } : {}),
        now: NOW,
      }),
    ],
  });
  return createGateZeroVerifier({
    registry,
    server: "cloudbank",
    clock: () => clockNow,
    ...(options.maxPopAgeSeconds !== undefined ? { maxPopAgeSeconds: options.maxPopAgeSeconds } : {}),
    ...(options.maxNonces !== undefined ? { maxNonces: options.maxNonces } : {}),
  });
}

const proof = (overrides: { key?: SigningKey; method?: string; target?: string; body?: string; now?: Date; chain?: DelegationToken[]; issuerDomain?: string } = {}) =>
  createAgentProofHeader({
    issuerDomain: overrides.issuerDomain ?? DOMAIN,
    delegationChain: overrides.chain ?? CHAIN,
    leafPrivateKey: overrides.key ?? CODER,
    method: overrides.method ?? "POST",
    target: overrides.target ?? TARGET,
    body: overrides.body ?? BODY,
    now: overrides.now ?? clockNow,
  });

const request = (header: string | undefined, overrides: Partial<VerifyRequestInput> = {}): VerifyRequestInput => ({
  header,
  method: "POST",
  target: TARGET,
  body: BODY,
  tool: "charge",
  amountMinor: 900,
  currency: "USD",
  ...overrides,
});

/** What a thief holding only the chain can do: sign the PoP with a key of their own. */
function forgedHeader(key: SigningKey): string {
  const leaf = CHAIN[CHAIN.length - 1] as DelegationToken;
  const unsigned = { method: "POST", target: TARGET, bodyHash: hashBody(BODY), timestamp: Math.floor(clockNow.getTime() / 1000), nonce: "n".repeat(22) };
  const signature = sign(null, popSigningInput(unsigned, hashToken(leaf)), key.privateKey).toString("base64url");
  const envelope = { protocolVersion: PROTOCOL_VERSION, issuerDomain: DOMAIN, delegationChain: CHAIN, pop: { ...unsigned, signature } };
  return Buffer.from(canonicalJson(envelope), "utf8").toString("base64url");
}

afterEach(() => {
  clockNow = at(120);
});

describe("valid requests", () => {
  it("valid PoP + delegation + spend mandate -> identity with the effective (tightest) budget", async () => {
    const verifier = setup();
    const result = await verifier.verifyRequest(request(proof()));
    expect(result).toEqual({
      ok: true,
      identity: {
        issuerDomain: DOMAIN,
        rootPrincipal: "user:alice",
        agent: "coder-agent",
        chainPath: ["user:alice", "planner-agent", "coder-agent"],
        depth: 1,
        budget: { currency: "USD", maxPerCallMinor: 1000, maxTotalMinor: 4000 },
        keyId: ROOT.keyId,
        nonce: expect.stringMatching(/^[A-Za-z0-9_-]{22}$/),
      },
    });
  });

  it("unpriced requests skip the spend check; method case and Uint8Array bodies are handled", async () => {
    const verifier = setup();
    const ok = await verifier.verifyRequest(request(proof(), { amountMinor: undefined, currency: undefined, method: "post", body: Buffer.from(BODY) }));
    expect(ok.ok).toBe(true);
  });
});

describe("Proof-of-Possession", () => {
  it("a stolen chain without the leaf private key (PoP signed by another key) -> 401", async () => {
    for (const key of [ATTACKER, PLANNER, ROOT]) {
      expect(await setup().verifyRequest(request(forgedHeader(key)))).toMatchObject({ ok: false, statusCode: 401, code: "POP_INVALID_SIGNATURE" });
    }
  });

  it("createAgentProofHeader refuses a key that is not the leaf's", () => {
    expect(() => proof({ key: ATTACKER })).toThrow(ProofEnvelopeError);
  });

  it.each<[string, Partial<VerifyRequestInput>]>([
    ["HTTP method", { method: "PUT" }],
    ["target path", { target: "https://api.cloudbank.example/v1/refund" }],
    ["target host (another service, same path)", { target: "https://api.otherbank.example/v1/charge" }],
    ["query string", { target: `${TARGET}?amount=1` }],
    ["1-byte body change", { body: BODY.replace("900", "990") }],
    ["empty body", { body: "" }],
  ])("tampered %s -> 401 POP_MISMATCH", async (_name, overrides) => {
    expect(await setup().verifyRequest(request(proof(), overrides))).toMatchObject({ ok: false, statusCode: 401, code: "POP_MISMATCH" });
  });

  it("a tampered signed field (pop.bodyHash swapped for the new body's) breaks the signature", async () => {
    const parsed = parseAgentProofHeader(proof());
    if (!parsed.ok) throw new Error("parse");
    const tampered = { ...parsed.envelope, pop: { ...parsed.envelope.pop, bodyHash: hashBody("{}") } };
    const header = Buffer.from(canonicalJson(tampered), "utf8").toString("base64url");
    expect(await setup().verifyRequest(request(header, { body: "{}" }))).toMatchObject({ code: "POP_INVALID_SIGNATURE" });
  });

  it("replay of the exact same header: first succeeds, second fails with REPLAY_DETECTED", async () => {
    const verifier = setup();
    const header = proof();
    expect((await verifier.verifyRequest(request(header))).ok).toBe(true);
    expect(await verifier.verifyRequest(request(header))).toMatchObject({ ok: false, statusCode: 401, code: "REPLAY_DETECTED" });
    // A fresh proof (new nonce) for the same request is fine.
    expect((await verifier.verifyRequest(request(proof()))).ok).toBe(true);
  });

  it("20 concurrent submissions of one captured header -> exactly one is accepted", async () => {
    const verifier = setup();
    const header = proof();
    const results = await Promise.all(Array.from({ length: 20 }, () => verifier.verifyRequest(request(header))));
    expect(results.filter((r) => r.ok)).toHaveLength(1);
  });

  it("stale or future PoP timestamps -> 401 POP_STALE (default ±60 s); after the window a replay is stale, not accepted", async () => {
    const verifier = setup();
    expect(await verifier.verifyRequest(request(proof({ now: at(120 - 61) })))).toMatchObject({ statusCode: 401, code: "POP_STALE" });
    expect(await verifier.verifyRequest(request(proof({ now: at(120 + 61) })))).toMatchObject({ statusCode: 401, code: "POP_STALE" });
    expect((await verifier.verifyRequest(request(proof({ now: at(120 - 59) })))).ok).toBe(true);

    const header = proof();
    expect((await verifier.verifyRequest(request(header))).ok).toBe(true);
    clockNow = at(120 + 3600 * 0 + 300); // nonce long pruned, but the timestamp is stale
    expect(await verifier.verifyRequest(request(header))).toMatchObject({ code: "POP_STALE" });
  });

  it("the replay cache is pruned and bounded (full -> fail-closed)", async () => {
    const verifier = setup({ maxNonces: 2, maxPopAgeSeconds: 10 });
    expect((await verifier.verifyRequest(request(proof()))).ok).toBe(true);
    expect((await verifier.verifyRequest(request(proof()))).ok).toBe(true);
    expect(await verifier.verifyRequest(request(proof()))).toMatchObject({ ok: false, code: "REPLAY_CACHE_FULL" });
    clockNow = at(120 + 30); // older nonces expire
    expect((await verifier.verifyRequest(request(proof()))).ok).toBe(true);
    expect(verifier.replayCacheSize).toBe(1);
  });
});

describe("issuer trust and revocation", () => {
  it("missing header / garbage / unknown issuer -> 401", async () => {
    const verifier = setup();
    expect(await verifier.verifyRequest(request(undefined))).toMatchObject({ statusCode: 401, code: "MISSING_PROOF" });
    expect(await verifier.verifyRequest(request("not-a-proof"))).toMatchObject({ statusCode: 401, code: "INVALID_PROOF" });
    expect(await verifier.verifyRequest(request(proof({ issuerDomain: "evil.example" })))).toMatchObject({ statusCode: 401, code: "UNKNOWN_ISSUER" });
  });

  it("a chain minted by another company's root key does not verify under acme.example", async () => {
    const other = newKey();
    const foreign = [
      createRootDelegation(other, {
        rootPrincipal: "user:mallory",
        subject: "coder-agent",
        subjectPublicKeyPem: CODER.publicKeyPem,
        scope: { servers: ["cloudbank"], tools: ["charge"] },
        maxDepth: 0,
        ttlSeconds: 3600,
        now: NOW,
      }),
    ];
    expect(await setup().verifyRequest(request(proof({ chain: foreign }), { amountMinor: undefined, currency: undefined }))).toMatchObject({
      statusCode: 401,
      code: "INVALID_DELEGATION",
    });
  });

  it("revoked root key -> 401 KEY_REVOKED", async () => {
    expect(await setup({ rootStatus: "revoked" }).verifyRequest(request(proof()))).toMatchObject({ ok: false, statusCode: 401, code: "KEY_REVOKED" });
  });

  it("revoked token anywhere in the chain (root or leaf) -> 401 TOKEN_REVOKED", async () => {
    for (const token of CHAIN) {
      expect(await setup({ revokedTokenIds: [token.id] }).verifyRequest(request(proof()))).toMatchObject({ ok: false, statusCode: 401, code: "TOKEN_REVOKED" });
    }
  });

  it("a tool outside the delegated scope -> 403 SCOPE_DENIED; an expired chain -> 401", async () => {
    expect(await setup().verifyRequest(request(proof(), { tool: "refund" }))).toMatchObject({ statusCode: 403, code: "SCOPE_DENIED" });
    clockNow = at(7200);
    expect(await setup().verifyRequest(request(proof()))).toMatchObject({ statusCode: 401, code: "INVALID_DELEGATION" });
  });
});

describe("spend mandates", () => {
  it.each<[string, Partial<VerifyRequestInput>, string]>([
    ["above the leaf's per-call mandate", { amountMinor: 1001 }, "SPEND_MANDATE_EXCEEDED"],
    ["a different currency", { currency: "EUR" }, "SPEND_MANDATE_EXCEEDED"],
    ["an amount without a currency", { currency: undefined }, "INVALID_SPEND_REQUEST"],
    ["a float amount", { amountMinor: 9.5 }, "INVALID_SPEND_REQUEST"],
    ["a negative amount", { amountMinor: -1 }, "INVALID_SPEND_REQUEST"],
  ])("%s -> 403", async (_name, overrides, code) => {
    expect(await setup().verifyRequest(request(proof(), overrides))).toMatchObject({ ok: false, statusCode: 403, code });
  });

  it("exactly at the mandate is accepted", async () => {
    expect((await setup().verifyRequest(request(proof(), { amountMinor: 1000 }))).ok).toBe(true);
  });

  it("a priced request from a chain without any mandate -> 403 SPEND_MANDATE_MISSING (unless allowed)", async () => {
    const unbudgeted = [
      createRootDelegation(ROOT, {
        rootPrincipal: "user:alice",
        subject: "coder-agent",
        subjectPublicKeyPem: CODER.publicKeyPem,
        scope: { servers: ["cloudbank"], tools: ["charge"] },
        maxDepth: 0,
        ttlSeconds: 3600,
        now: NOW,
      }),
    ];
    expect(await setup().verifyRequest(request(proof({ chain: unbudgeted })))).toMatchObject({ statusCode: 403, code: "SPEND_MANDATE_MISSING" });
    const registry = new TrustRegistry({ pinned: [createRegistryDocument({ issuerDomain: DOMAIN, keys: [{ publicKeyPem: ROOT.publicKeyPem }] })] });
    const lenient = createGateZeroVerifier({ registry, server: "cloudbank", clock: () => clockNow, allowUnbudgetedSpend: true });
    expect((await lenient.verifyRequest(request(proof({ chain: unbudgeted })))).ok).toBe(true);
  });
});

describe("header parsing (fail-closed)", () => {
  it("rejects oversized, non-canonical, non-JSON and schema-violating headers without throwing", () => {
    const good = proof();
    expect(parseAgentProofHeader(good).ok).toBe(true);
    for (const bad of [
      undefined,
      "",
      "A".repeat(MAX_PROOF_HEADER_BYTES + 1),
      `${good}=`,
      "!!!",
      Buffer.from("not json").toString("base64url"),
      Buffer.from(JSON.stringify({ protocolVersion: "2.0" })).toString("base64url"),
      Buffer.from(canonicalJson({ ...(parseAgentProofHeader(good) as { envelope: object }).envelope, extra: 1 })).toString("base64url"),
      42,
    ]) {
      expect(parseAgentProofHeader(bad).ok).toBe(false);
    }
  });

  it("refuses invalid issuer domains and targets at creation", () => {
    for (const issuerDomain of ["ACME.example", "127.0.0.1", "localhost", "acme.example."]) {
      expect(() => proof({ issuerDomain })).toThrow(ProofEnvelopeError);
    }
    for (const target of ["/v1/charge", "ftp://x.example/a", "https://u:p@x.example/a", "https://x.example/a#frag"]) {
      expect(() => proof({ target })).toThrow(ProofEnvelopeError);
    }
  });
});

describe("verifyNodeHttpRequest + rejectUnverified (real node:http)", () => {
  let server: Server | undefined;
  afterEach(() => server?.close());

  async function serve(verifier: GateZeroVerifier): Promise<string> {
    server = createServer((req, res) => {
      void (async () => {
        const { result, body } = await verifyNodeHttpRequest(verifier, req, {
          origin: "https://api.cloudbank.example",
          tool: "charge",
          spend: (raw) => {
            const parsed: unknown = JSON.parse(raw.toString("utf8"));
            const amount = (parsed as { amount?: unknown }).amount;
            if (typeof amount !== "number") throw new Error("no amount");
            return { amountMinor: amount, currency: "USD" };
          },
        });
        if (!result.ok) return rejectUnverified(res, result);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ agent: result.identity.agent, bytes: body.length }));
      })();
    });
    await new Promise<void>((r) => server?.listen(0, "127.0.0.1", r));
    return `http://127.0.0.1:${(server?.address() as AddressInfo).port}`;
  }

  it("protects an endpoint: 200 with identity, 401 + WWW-Authenticate, 403, replay 401", async () => {
    const base = await serve(setup());
    const post = (headers: Record<string, string>, body = BODY) => fetch(`${base}/v1/charge`, { method: "POST", headers, body });
    const header = proof();

    const ok = await post({ "x-gatezero-proof": header });
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ agent: "coder-agent", bytes: BODY.length });

    const replay = await post({ "x-gatezero-proof": header });
    expect(replay.status).toBe(401);
    expect(replay.headers.get("www-authenticate")).toBe('GateZero-Proof error="REPLAY_DETECTED"');
    expect(await replay.json()).toMatchObject({ error: "REPLAY_DETECTED" });

    expect((await post({})).status).toBe(401);
    const big = JSON.stringify({ amount: 2000, currency: "USD" });
    expect((await post({ "x-gatezero-proof": proof({ body: big }) }, big)).status).toBe(403);
    // Unpriceable body -> refused, never waved through.
    expect((await post({ "x-gatezero-proof": proof({ body: "[]" }) }, "[]")).status).toBe(403);
  });
});
