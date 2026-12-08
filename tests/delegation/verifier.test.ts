import { describe, expect, it } from "vitest";
import { createSignedCheckpoint, signHash } from "../../src/audit/index.js";
import {
  MAX_CHAIN_LENGTH,
  createRootDelegation,
  delegateToken,
  hashToken,
  verifyDelegationChain,
  type DelegationFailureCode,
  type DelegationToken,
} from "../../src/delegation/index.js";
import { ATTACKER, CODER, NOW, PLANNER, REVIEWER, ROOT, at, forgeChild, newKey, resign, rootGrant, threeHopChain } from "./helpers.js";

const options = (overrides: Partial<Parameters<typeof verifyDelegationChain>[1]> = {}) => ({
  trustedRootKeys: [ROOT.publicKeyPem],
  server: "github",
  tool: "get_repo",
  now: at(120),
  ...overrides,
});

function expectFail(chain: unknown, code: DelegationFailureCode, failedIndex: number, opts = options()): string {
  const result = verifyDelegationChain(chain, opts);
  expect(result).toMatchObject({ ok: false, code, failedIndex });
  return result.ok ? "" : result.reason;
}

describe("valid chains", () => {
  it("user:alice -> planner-agent -> coder-agent verifies with the full chainPath", () => {
    expect(verifyDelegationChain(threeHopChain(), options())).toEqual({
      ok: true,
      rootPrincipal: "user:alice",
      subject: "coder-agent",
      depth: 1,
      chainPath: ["user:alice", "planner-agent", "coder-agent"],
      effectiveExpiresAt: at(60 + 1800).toISOString(),
      mandates: [],
    });
  });

  it("root-only chain authorizes its direct subject", () => {
    expect(verifyDelegationChain([rootGrant()], options({ tool: "create_issue" }))).toMatchObject({
      ok: true,
      depth: 0,
      chainPath: ["user:alice", "planner-agent"],
    });
  });

  it("a 4-principal chain within maxDepth verifies", () => {
    const [root, child] = threeHopChain();
    const grandchild = delegateToken(child!, CODER, { subject: "reviewer-agent", subjectPublicKeyPem: REVIEWER.publicKeyPem, scope: { servers: ["github"], tools: ["get_repo"] }, now: at(90) });
    expect(verifyDelegationChain([root, child, grandchild], options())).toMatchObject({
      ok: true,
      depth: 2,
      chainPath: ["user:alice", "planner-agent", "coder-agent", "reviewer-agent"],
    });
  });

  it("several trusted roots are supported", () => {
    expect(verifyDelegationChain(threeHopChain(), options({ trustedRootKeys: [newKey().publicKeyPem, ROOT.publicKeyPem] }))).toMatchObject({ ok: true });
  });
});

describe("ATTACKS: every invariant is re-verified independently", () => {
  it("privilege escalation: planner (get_* only) forges a validly signed child granting delete_*", () => {
    const root = rootGrant();
    const forged = forgeChild(root, PLANNER, { scope: { servers: ["github"], tools: ["delete_*"] } });
    const reason = expectFail([root, forged], "PRIVILEGE_ESCALATION", 1, options({ tool: "delete_repository" }));
    expect(reason).toMatch(/delete_\*/);
  });

  it("privilege escalation: ... or granting *", () => {
    const root = rootGrant();
    expectFail([root, forgeChild(root, PLANNER, { scope: { servers: ["github"], tools: ["*"] } })], "PRIVILEGE_ESCALATION", 1);
  });

  it("privilege escalation: ... or adding a server", () => {
    const root = rootGrant();
    expectFail([root, forgeChild(root, PLANNER, { scope: { servers: ["github", "postgres"], tools: ["get_*"] } })], "PRIVILEGE_ESCALATION", 1, options({ server: "postgres" }));
  });

  it("expiry extension: child expiresAt later than the parent's", () => {
    const root = rootGrant();
    const reason = expectFail([root, forgeChild(root, PLANNER, { expiresAt: at(7200).toISOString() })], "PRIVILEGE_ESCALATION", 1);
    expect(reason).toMatch(/later than the parent/);
  });

  it("maxDepth raised by a child", () => {
    const root = rootGrant();
    expectFail([root, forgeChild(root, PLANNER, { maxDepth: 5 })], "PRIVILEGE_ESCALATION", 1);
  });

  it("max depth: a chain deeper than the root's maxDepth", () => {
    const root = rootGrant({ maxDepth: 1 });
    const c1 = delegateToken(root, PLANNER, { subject: "coder-agent", subjectPublicKeyPem: CODER.publicKeyPem, scope: root.scope, now: at(10) });
    const c2 = forgeChild(c1, CODER, { subject: "reviewer-agent", subjectPublicKeyPem: REVIEWER.publicKeyPem, issuedAt: at(20).toISOString() });
    expectFail([root, c1, c2], "DEPTH_EXCEEDED", 2);
  });

  it("max depth: more tokens than the global cap", () => {
    expectFail(new Array(MAX_CHAIN_LENGTH + 1).fill(rootGrant()), "DEPTH_EXCEEDED", MAX_CHAIN_LENGTH);
  });

  it("untrusted root: a self-made root key", () => {
    const fake = createRootDelegation(ATTACKER, {
      rootPrincipal: "user:alice",
      subject: "planner-agent",
      subjectPublicKeyPem: PLANNER.publicKeyPem,
      scope: { servers: ["*"], tools: ["*"] },
      maxDepth: 5,
      ttlSeconds: 3600,
      now: NOW,
    });
    expectFail([fake], "UNTRUSTED_ROOT", 0);
  });

  it("untrusted root: no trusted keys configured at all", () => {
    expectFail(threeHopChain(), "UNTRUSTED_ROOT", 0, options({ trustedRootKeys: [] }));
    expectFail(threeHopChain(), "UNTRUSTED_ROOT", 0, options({ trustedRootKeys: ["not a key"] }));
  });

  it("forged signature: root scope widened and the old signature kept", () => {
    const root = rootGrant();
    expectFail([{ ...root, scope: { servers: ["*"], tools: ["*"] } }], "INVALID_SIGNATURE", 0);
  });

  it("forged signature: root re-signed by the attacker but claiming the trusted keyId", () => {
    const root = rootGrant();
    expectFail([resign({ ...root, scope: { servers: ["*"], tools: ["*"] } }, ATTACKER)], "INVALID_SIGNATURE", 0);
  });

  it("forged signature: a child signed by someone other than the parent's subject", () => {
    const root = rootGrant();
    const forged = forgeChild(root, ATTACKER, { keyId: PLANNER.keyId });
    expectFail([root, forged], "INVALID_SIGNATURE", 1);
    expectFail([root, forgeChild(root, ATTACKER)], "INVALID_SIGNATURE", 1);
  });

  it("forged signature: the leaf's subject swapped after signing", () => {
    const [root, child] = threeHopChain();
    expectFail([root, { ...child!, subject: "attacker-agent" }], "INVALID_SIGNATURE", 1);
  });

  it("tampered parentHash (child grafted onto a different parent)", () => {
    const [root] = threeHopChain();
    const otherRoot = rootGrant();
    const graft = delegateToken(otherRoot, PLANNER, { subject: "coder-agent", subjectPublicKeyPem: CODER.publicKeyPem, scope: { servers: ["github"], tools: ["get_*"] }, now: at(10) });
    expectFail([root, graft], "BROKEN_LINK", 1);
    expectFail([root, forgeChild(root!, PLANNER, { parentHash: "0".repeat(64) })], "BROKEN_LINK", 1);
  });

  it("broken links: wrong issuer, root principal swap, skipped depth, missing parentHash", () => {
    const root = rootGrant();
    expectFail([root, forgeChild(root, PLANNER, { issuer: "someone-else" })], "BROKEN_LINK", 1);
    expectFail([root, forgeChild(root, PLANNER, { rootPrincipal: "user:mallory" })], "BROKEN_LINK", 1);
    expectFail([root, forgeChild(root, PLANNER, { depth: 2 })], "BROKEN_LINK", 1);
    const { parentHash: _p, ...noParent } = forgeChild(root, PLANNER);
    expectFail([root, resign(noParent as DelegationToken, PLANNER)], "BROKEN_LINK", 1);
  });

  it("domain replay: audit-entry and checkpoint signatures can never act as a delegation signature", () => {
    const root = rootGrant();
    const { signature: _s, ...body } = root;
    // Same key, same bytes, but the audit-entry domain.
    const entrySigned = { ...root, signature: signHash(hashToken(root), ROOT) };
    expectFail([entrySigned], "INVALID_SIGNATURE", 0);
    // Signed with the checkpoint domain prefix.
    expectFail([resign(root, ROOT, "gatezero/audit-checkpoint/v1\n")], "INVALID_SIGNATURE", 0);
    // A real checkpoint signature from the root key.
    const cp = createSignedCheckpoint({ seq: 1, lastHash: "a".repeat(64), policyHash: "p", timestamp: NOW }, ROOT);
    expectFail([{ ...body, signature: cp.signature }], "INVALID_SIGNATURE", 0);
  });

  it("swapping a subject key lets nobody sign for that subject", () => {
    const root = rootGrant();
    // Root is valid, but the attacker controls neither PLANNER's key nor can change root.subjectPublicKeyPem.
    const swapped = { ...root, subjectPublicKeyPem: ATTACKER.publicKeyPem };
    expectFail([swapped, forgeChild(swapped, ATTACKER)], "INVALID_SIGNATURE", 0);
  });
});

describe("validity windows", () => {
  it("expired leaf / expired root", () => {
    expectFail(threeHopChain(), "EXPIRED", 1, options({ now: at(60 + 1800) }));
    expectFail(threeHopChain(), "EXPIRED", 0, options({ now: at(3600) }));
  });

  it("not yet valid (issuedAt in the future), with optional clock tolerance", () => {
    expectFail(threeHopChain(), "NOT_YET_VALID", 1, options({ now: at(30) }));
    expect(verifyDelegationChain(threeHopChain(), options({ now: at(30), clockToleranceMs: 60_000 }))).toMatchObject({ ok: true });
    expectFail(threeHopChain(), "NOT_YET_VALID", 0, options({ now: at(-1) }));
  });

  it("child issued before its parent is a broken link", () => {
    const root = rootGrant();
    expectFail([root, forgeChild(root, PLANNER, { issuedAt: at(-10).toISOString() })], "BROKEN_LINK", 1);
  });
});

describe("scope of the requested call", () => {
  it("leaf scope must include the server and tool", () => {
    expectFail(threeHopChain(), "SCOPE_DENIED", 1, options({ tool: "create_issue" })); // root had it, leaf does not
    expectFail(threeHopChain(), "SCOPE_DENIED", 1, options({ server: "postgres" }));
  });
});

describe("malformed input never throws", () => {
  it.each<[string, unknown, DelegationFailureCode]>([
    ["empty array", [], "EMPTY_CHAIN"],
    ["not an array", { token: 1 }, "INVALID_TOKEN"],
    ["null", null, "INVALID_TOKEN"],
    ["string token", ["abc"], "INVALID_TOKEN"],
    ["extra field", [{ ...rootGrant(), admin: true }], "INVALID_TOKEN"],
    ["__proto__ key", [JSON.parse(`{"__proto__":{"x":1}}`) as unknown], "INVALID_TOKEN"],
  ])("%s -> %s", (_l, chain, code) => {
    const result = verifyDelegationChain(chain, options());
    expect(result).toMatchObject({ ok: false, code });
  });

  it("is fast enough for the hot path (<10 ms for a 3-token chain)", () => {
    const [root, child] = threeHopChain();
    const grandchild = delegateToken(child!, CODER, { subject: "reviewer-agent", subjectPublicKeyPem: REVIEWER.publicKeyPem, scope: { servers: ["github"], tools: ["get_repo"] }, now: at(90) });
    const chain = [root, child, grandchild];
    const opts = options({ trustedRootKeys: [ROOT.publicKeyPem] });
    verifyDelegationChain(chain, opts);
    const times: number[] = [];
    for (let i = 0; i < 50; i++) {
      const t = performance.now();
      verifyDelegationChain(chain, opts);
      times.push(performance.now() - t);
    }
    times.sort((a, b) => a - b);
    expect(times[Math.floor(times.length * 0.95)]).toBeLessThan(10);
  });
});

