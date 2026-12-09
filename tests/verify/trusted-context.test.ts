/**
 * gatezero-core/verify: counterparties can require that an agent request
 * comes from a session that has NOT ingested untrusted data, attested by a
 * gateway-signed ActionReceipt bound into the PoP signature.
 */
import { randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createRootDelegation, type DelegationToken } from "../../src/delegation/index.js";
import { issueActionReceipt, receiptHash, type ActionReceipt, type ActionReceiptBody } from "../../src/receipts/index.js";
import type { SigningKey } from "../../src/audit/index.js";
import {
  TrustRegistry,
  createAgentProofHeader,
  createGateZeroVerifier,
  createRegistryDocument,
  parseAgentProofHeader,
  ProofEnvelopeError,
  type GateZeroVerifierOptions,
} from "../../src/verify/index.js";
import { canonicalJson } from "../../src/utils/canonical.js";
import { ATTACKER, CODER, NOW, ROOT, at } from "../delegation/helpers.js";

const DOMAIN = "acme.example";
const TARGET = "https://api.partner.example/v1/issues";
const BODY = JSON.stringify({ title: "Summary" });
const HEX = "a".repeat(64);

const CHAIN: DelegationToken[] = [
  createRootDelegation(ROOT, {
    rootPrincipal: "user:alice",
    subject: "coder-agent",
    subjectPublicKeyPem: CODER.publicKeyPem,
    scope: { servers: ["partner"], tools: ["create_issue"] },
    maxDepth: 0,
    ttlSeconds: 3600,
    now: NOW,
  }),
];

const TAINT = [{ tool: "read_email", server: "workspace", requestId: randomUUID(), labels: ["external-email"], timestamp: at(90).toISOString() }];

function receipt(overrides: Partial<ActionReceiptBody> = {}, key: SigningKey = ROOT, legacy = false): ActionReceipt {
  const body: ActionReceiptBody = {
    receiptId: randomUUID(),
    requestId: randomUUID(),
    issuedAt: at(100).toISOString(),
    server: "workspace",
    tool: "read_email",
    argsHash: HEX,
    resultHash: HEX,
    isError: false,
    policyHash: HEX,
    matchedRuleId: "read-inbox",
    effect: "allow",
    integrity: "trusted",
    auditSeq: 7,
    auditEntryHash: HEX,
    ...overrides,
  };
  if (legacy) delete (body as { integrity?: unknown }).integrity;
  return issueActionReceipt(body, key);
}

const TRUSTED = receipt();
const TAINTED = receipt({ integrity: "untrusted", taintSources: TAINT });

function verifier(options: Partial<GateZeroVerifierOptions> = {}) {
  const registry = new TrustRegistry({ pinned: [createRegistryDocument({ issuerDomain: DOMAIN, keys: [{ publicKeyPem: ROOT.publicKeyPem }], now: NOW })] });
  return createGateZeroVerifier({ registry, server: "partner", clock: () => at(120), ...options });
}

const proof = (contextReceipt?: ActionReceipt) =>
  createAgentProofHeader({
    issuerDomain: DOMAIN,
    delegationChain: CHAIN,
    leafPrivateKey: CODER,
    method: "POST",
    target: TARGET,
    body: BODY,
    now: at(120),
    ...(contextReceipt !== undefined ? { contextReceipt } : {}),
  });

const verify = (v: ReturnType<typeof verifier>, header: string) => v.verifyRequest({ header, method: "POST", target: TARGET, body: BODY, tool: "create_issue" });

describe("verify: requireTrustedContext", () => {
  it("accepts a request attested by a trusted-session receipt and exposes the context", async () => {
    const result = await verify(verifier({ requireTrustedContext: true }), proof(TRUSTED));
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.identity.context).toMatchObject({ receiptId: TRUSTED.receiptId, integrity: "trusted", taintSources: [], keyId: ROOT.keyId });
  });

  it("rejects a tainted session with 403 TAINTED_SESSION_REJECTED", async () => {
    const result = await verify(verifier({ requireTrustedContext: true }), proof(TAINTED));
    expect(result).toMatchObject({ ok: false, statusCode: 403, code: "TAINTED_SESSION_REJECTED" });
    if (!result.ok) expect(result.reason).toMatch(/workspace\/read_email/);
  });

  it("rejects a declassified receipt too: declassification is one call at the gateway, not a clean session", async () => {
    const declassified = receipt({
      tool: "create_issue",
      effect: "require_approval",
      integrity: "untrusted",
      taintSources: TAINT,
      declassifiedBy: "alice",
      approval: { approvalId: "b".repeat(32), approverId: "alice", approvedAt: at(95).toISOString(), argsHash: HEX },
    });
    const result = await verify(verifier({ requireTrustedContext: true }), proof(declassified));
    expect(result).toMatchObject({ ok: false, code: "TAINTED_SESSION_REJECTED" });
    if (!result.ok) expect(result.reason).toMatch(/declassified by alice/);
  });

  it("rejects a pre-IFC receipt without an integrity claim (fail-closed)", async () => {
    const old = receipt({}, ROOT, true);
    expect(old.integrity).toBeUndefined();
    expect(await verify(verifier({ requireTrustedContext: true }), proof(old))).toMatchObject({ ok: false, code: "TAINTED_SESSION_REJECTED" });
  });

  it("rejects a request without any context receipt", async () => {
    expect(await verify(verifier({ requireTrustedContext: true }), proof())).toMatchObject({ ok: false, statusCode: 403, code: "CONTEXT_RECEIPT_MISSING" });
  });

  it("rejects a receipt not signed by an active issuer key", async () => {
    const forged = receipt({}, ATTACKER);
    expect(await verify(verifier({ requireTrustedContext: true }), proof(forged))).toMatchObject({ ok: false, statusCode: 401, code: "INVALID_CONTEXT_RECEIPT" });
  });

  it("rejects a tampered receipt (tainted -> trusted) even if the PoP is re-signed over it", async () => {
    const flipped = { ...TAINTED, integrity: "trusted" } as Record<string, unknown>;
    delete flipped["taintSources"];
    const header = proof(flipped as unknown as ActionReceipt);
    expect(await verify(verifier({ requireTrustedContext: true }), header)).toMatchObject({ ok: false, code: "INVALID_CONTEXT_RECEIPT" });
  });

  it("binds the receipt into the PoP: swapping in another receipt breaks the signature", async () => {
    const header = proof(TAINTED);
    const parsed = parseAgentProofHeader(header);
    if (!parsed.ok) throw new Error(parsed.reason);
    const swapped = Buffer.from(canonicalJson({ ...parsed.envelope, contextReceipt: TRUSTED }), "utf8").toString("base64url");
    expect(await verify(verifier({ requireTrustedContext: true }), swapped)).toMatchObject({ ok: false, code: "POP_INVALID_SIGNATURE" });
    // Stripping the receipt off a tainted request also breaks the signature.
    const { contextReceipt: _r, ...bare } = parsed.envelope;
    const stripped = Buffer.from(canonicalJson(bare), "utf8").toString("base64url");
    expect(await verify(verifier(), stripped)).toMatchObject({ ok: false, code: "POP_INVALID_SIGNATURE" });
    expect(receiptHash(TAINTED)).not.toBe(receiptHash(TRUSTED));
  });

  it("rejects a stale receipt", async () => {
    const old = receipt({ issuedAt: at(-1000).toISOString() });
    expect(await verify(verifier({ requireTrustedContext: true }), proof(old))).toMatchObject({ ok: false, code: "CONTEXT_RECEIPT_STALE" });
    expect(await verify(verifier({ requireTrustedContext: true, maxContextAgeSeconds: 3600 }), proof(old))).toMatchObject({ ok: true });
  });

  it("rejects a receipt issued for a different principal", async () => {
    const other = receipt({ delegation: { rootPrincipal: "user:mallory", subject: "x", depth: 0, chainPath: ["user:mallory", "x"] } });
    expect(await verify(verifier({ requireTrustedContext: true }), proof(other))).toMatchObject({ ok: false, code: "INVALID_CONTEXT_RECEIPT" });
  });

  it("without requireTrustedContext: no receipt is fine, a tainted one is reported, a forged one is still refused", async () => {
    expect(await verify(verifier(), proof())).toMatchObject({ ok: true });
    const tainted = await verify(verifier(), proof(TAINTED));
    expect(tainted.ok).toBe(true);
    if (tainted.ok) expect(tainted.identity.context).toMatchObject({ integrity: "untrusted", taintSources: TAINT });
    expect(await verify(verifier(), proof(receipt({}, ATTACKER)))).toMatchObject({ ok: false, code: "INVALID_CONTEXT_RECEIPT" });
  });

  it("validates options and receipts at the edges", () => {
    expect(() => verifier({ maxContextAgeSeconds: 0 })).toThrow(RangeError);
    expect(() => proof({ nope: true } as unknown as ActionReceipt)).toThrow(ProofEnvelopeError);
  });
});
