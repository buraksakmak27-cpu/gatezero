import { describe, expect, it } from "vitest";
import {
  DelegationError,
  DelegationTokenSchema,
  createRootDelegation,
  delegateToken,
  hashToken,
  verifyTokenSignature,
} from "../../src/delegation/index.js";
import { loadPublicKey } from "../../src/audit/index.js";
import { ATTACKER, CODER, NOW, PLANNER, REVIEWER, ROOT, at, rootGrant, threeHopChain } from "./helpers.js";

const codeOf = (fn: () => unknown): string | undefined => {
  try {
    fn();
    return undefined;
  } catch (err: unknown) {
    expect(err).toBeInstanceOf(DelegationError);
    return (err as DelegationError).code;
  }
};

describe("createRootDelegation", () => {
  it("mints a strict, signed depth-0 grant", () => {
    const root = rootGrant();
    expect(DelegationTokenSchema.parse(root)).toEqual(root);
    expect(root).toMatchObject({
      version: 1,
      depth: 0,
      maxDepth: 2,
      rootPrincipal: "user:alice",
      issuer: "user:alice",
      subject: "planner-agent",
      issuedAt: NOW.toISOString(),
      expiresAt: at(3600).toISOString(),
      keyId: ROOT.keyId,
    });
    expect(root.parentHash).toBeUndefined();
    expect(root.id).toMatch(/^[0-9a-f]{32}$/);
    expect(verifyTokenSignature(root, loadPublicKey(ROOT.publicKeyPem))).toBe(true);
    expect(Object.isFrozen(root)).toBe(true);
  });

  it.each<[string, Partial<Parameters<typeof createRootDelegation>[1]>]>([
    ["maxDepth > 5", { maxDepth: 6 }],
    ["negative maxDepth", { maxDepth: -1 }],
    ["bad principal", { rootPrincipal: "alice smith" }],
    ["empty tools", { scope: { servers: ["github"], tools: [] } }],
    ["not an Ed25519 public key", { subjectPublicKeyPem: "nope" }],
    ["private key as subject key", { subjectPublicKeyPem: PLANNER.publicKeyPem.replace(/PUBLIC/g, "PRIVATE") }],
    ["both ttl and expiresAt", { expiresAt: at(10) }],
  ])("%s -> INVALID_PARAMS", (_l, overrides) => {
    expect(codeOf(() => rootGrant(overrides))).toBe("INVALID_PARAMS");
  });

  it("already expired -> INVALID_PARAMS", () => {
    const params = { rootPrincipal: "user:alice", subject: "planner-agent", subjectPublicKeyPem: PLANNER.publicKeyPem, scope: { servers: ["github"], tools: ["get_*"] }, maxDepth: 1, now: NOW };
    expect(codeOf(() => createRootDelegation(ROOT, { ...params, expiresAt: new Date(NOW.getTime() - 1) }))).toBe("INVALID_PARAMS");
  });
});

describe("delegateToken: strict attenuation at issuance", () => {
  it("issues a narrower child linked to its parent", () => {
    const [root, child] = threeHopChain();
    expect(child).toMatchObject({
      depth: 1,
      maxDepth: 2,
      parentHash: hashToken(root!),
      rootPrincipal: "user:alice",
      issuer: "planner-agent",
      subject: "coder-agent",
      keyId: PLANNER.keyId,
      expiresAt: at(60 + 1800).toISOString(),
      scope: { servers: ["github"], tools: ["get_*"] },
    });
  });

  it("inherits the parent's expiry when none is given", () => {
    const root = rootGrant();
    const child = delegateToken(root, PLANNER, { subject: "coder-agent", subjectPublicKeyPem: CODER.publicKeyPem, scope: root.scope, now: at(1) });
    expect(child.expiresAt).toBe(root.expiresAt);
  });

  const params = { subject: "coder-agent", subjectPublicKeyPem: CODER.publicKeyPem, now: at(60) };
  it.each<[string, () => unknown, string]>([
    ["tools widened to *", () => delegateToken(rootGrant(), PLANNER, { ...params, scope: { servers: ["github"], tools: ["*"] } }), "PRIVILEGE_ESCALATION"],
    ["tools widened to delete_*", () => delegateToken(rootGrant(), PLANNER, { ...params, scope: { servers: ["github"], tools: ["delete_*"] } }), "PRIVILEGE_ESCALATION"],
    ["new server", () => delegateToken(rootGrant(), PLANNER, { ...params, scope: { servers: ["github", "postgres"], tools: ["get_repo"] } }), "PRIVILEGE_ESCALATION"],
    ["server glob widened", () => delegateToken(rootGrant(), PLANNER, { ...params, scope: { servers: ["*"], tools: ["get_repo"] } }), "PRIVILEGE_ESCALATION"],
    ["lifetime extended", () => delegateToken(rootGrant(), PLANNER, { ...params, scope: { servers: ["github"], tools: ["get_*"] }, expiresAt: at(7200) }), "PRIVILEGE_ESCALATION"],
    ["maxDepth raised", () => delegateToken(rootGrant(), PLANNER, { ...params, scope: { servers: ["github"], tools: ["get_*"] }, maxDepth: 3 }), "PRIVILEGE_ESCALATION"],
    ["depth beyond maxDepth", () => delegateToken(rootGrant({ maxDepth: 0 }), PLANNER, { ...params, scope: { servers: ["github"], tools: ["get_*"] } }), "DEPTH_EXCEEDED"],
    ["signed with someone else's key", () => delegateToken(rootGrant(), ATTACKER, { ...params, scope: { servers: ["github"], tools: ["get_*"] } }), "ISSUER_KEY_MISMATCH"],
    ["parent expired", () => delegateToken(rootGrant(), PLANNER, { ...params, scope: { servers: ["github"], tools: ["get_*"] }, now: at(3600) }), "EXPIRED"],
  ])("%s -> %s", (_l, fn, code) => {
    expect(codeOf(fn)).toBe(code);
  });

  it("a child with maxDepth 1 cannot delegate further", () => {
    const root = rootGrant();
    const child = delegateToken(root, PLANNER, { ...params, scope: { servers: ["github"], tools: ["get_*"] }, maxDepth: 1 });
    expect(
      codeOf(() => delegateToken(child, CODER, { subject: "reviewer-agent", subjectPublicKeyPem: REVIEWER.publicKeyPem, scope: child.scope, now: at(120) })),
    ).toBe("DEPTH_EXCEEDED");
  });
});
