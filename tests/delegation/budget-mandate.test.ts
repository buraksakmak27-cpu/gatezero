import { describe, expect, it } from "vitest";
import { delegateToken, DelegationError, verifyDelegationChain, type DelegationBudget, type DelegationToken } from "../../src/delegation/index.js";
import { CODER, PLANNER, ROOT, at, forgeChild, rootGrant } from "./helpers.js";

const PARENT_BUDGET: DelegationBudget = { currency: "USD", maxPerCallMinor: 2500, maxTotalMinor: 10_000 }; // $25 / call, $100 total
const verify = (chain: DelegationToken[]) =>
  verifyDelegationChain(chain, { trustedRootKeys: [ROOT.publicKeyPem], server: "github", tool: "get_repo", now: at(120) });

const child = (root: DelegationToken, budget?: DelegationBudget) =>
  delegateToken(root, PLANNER, {
    subject: "coder-agent",
    subjectPublicKeyPem: CODER.publicKeyPem,
    scope: { servers: ["github"], tools: ["get_*"] },
    now: at(60),
    ...(budget !== undefined ? { budget } : {}),
  });

describe("delegation spend mandates: strict attenuation", () => {
  const root = rootGrant({ budget: PARENT_BUDGET });

  it("a root grant can carry a mandate; a child may narrow it; the verifier reports every mandate on the chain", () => {
    const narrowed = child(root, { currency: "USD", maxPerCallMinor: 1000, maxTotalMinor: 4000 });
    const result = verify([root, narrowed]);
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.mandates).toEqual([
        { tokenId: root.id, ...PARENT_BUDGET },
        { tokenId: narrowed.id, currency: "USD", maxPerCallMinor: 1000, maxTotalMinor: 4000 },
      ]);
    }
  });

  it("a child without an explicit budget inherits the parent's (issuance default)", () => {
    expect(child(root).budget).toEqual(PARENT_BUDGET);
  });

  it("a child may ADD a mandate under a parent without one (tightening)", () => {
    const unbudgeted = rootGrant();
    const added = child(unbudgeted, { currency: "EUR", maxPerCallMinor: 100, maxTotalMinor: 100 });
    const result = verify([unbudgeted, added]);
    expect(result.ok && result.mandates).toEqual([{ tokenId: added.id, currency: "EUR", maxPerCallMinor: 100, maxTotalMinor: 100 }]);
  });

  describe.each<[string, DelegationBudget | undefined, RegExp]>([
    ["$101 total", { currency: "USD", maxPerCallMinor: 2500, maxTotalMinor: 10_100 }, /maxTotalMinor 10100 exceeds the parent's 10000/],
    ["$26 per call", { currency: "USD", maxPerCallMinor: 2600, maxTotalMinor: 10_000 }, /maxPerCallMinor 2600 exceeds the parent's 2500/],
    ["a different currency", { currency: "EUR", maxPerCallMinor: 100, maxTotalMinor: 100 }, /currency EUR differs/],
    ["omitting the budget", undefined, /cannot drop it/],
  ])("child with %s", (_name, budget, message) => {
    it("is refused at issuance (delegateToken)", () => {
      if (budget === undefined) return; // issuance inherits instead; the forged case below covers omission
      expect(() => child(root, budget)).toThrow(DelegationError);
      try {
        child(root, budget);
      } catch (err: unknown) {
        expect((err as DelegationError).code).toBe("PRIVILEGE_ESCALATION");
        expect((err as Error).message).toMatch(message);
      }
    });

    it("is rejected by the verifier as PRIVILEGE_ESCALATION when forged and self-signed", () => {
      const forged = forgeChild(root, PLANNER, { scope: { servers: ["github"], tools: ["get_*"] }, ...(budget !== undefined ? { budget } : {}) });
      const result = verify([root, forged]);
      expect(result).toMatchObject({ ok: false, code: "PRIVILEGE_ESCALATION", failedIndex: 1 });
      if (!result.ok) expect(result.reason).toMatch(message);
    });
  });

  it("malformed mandates are rejected by the token schema (floats, negatives, lowercase currency)", () => {
    for (const budget of [
      { currency: "USD", maxPerCallMinor: 12.5, maxTotalMinor: 100 },
      { currency: "USD", maxPerCallMinor: -1, maxTotalMinor: 100 },
      { currency: "usd", maxPerCallMinor: 1, maxTotalMinor: 100 },
    ]) {
      expect(() => rootGrant({ budget })).toThrow(DelegationError);
    }
  });
});
