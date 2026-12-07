import { randomUUID, sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import { generateSigningKeyPair, signHash, signingKeyFromPem } from "../../src/audit/signing.js";
import { DELEGATION_DOMAIN } from "../../src/delegation/token.js";
import {
  issueActionReceipt,
  RECEIPT_DOMAIN,
  receiptHash,
  resultForReceipt,
  verifyActionReceipt,
  type ActionReceipt,
  type ActionReceiptBody,
} from "../../src/receipts/index.js";
import { canonicalJson, sha256Hex } from "../../src/utils/canonical.js";

const pair = generateSigningKeyPair();
const signer = signingKeyFromPem(pair.privateKeyPem);
const other = generateSigningKeyPair();

const ARGS = { owner: "my-org", repo: "app", title: "Fix bug", token: "ghp_SECRET_never_in_receipt_123456" };
const RESULT = { content: [{ type: "text", text: "created issue #42" }] };

function body(overrides: Partial<ActionReceiptBody> = {}): ActionReceiptBody {
  const argsHash = receiptHash(ARGS);
  return {
    receiptId: randomUUID(),
    requestId: randomUUID(),
    issuedAt: "2026-12-08T10:00:00.000Z",
    server: "github",
    tool: "create_issue",
    argsHash,
    resultHash: receiptHash(RESULT),
    isError: false,
    policyHash: "a".repeat(64),
    matchedRuleId: "approve-writes",
    effect: "require_approval",
    approval: { approvalId: "b".repeat(32), approverId: "alice", approvedAt: "2026-12-08T09:59:50.000Z", argsHash },
    delegation: { rootPrincipal: "alice@example.com", subject: "coder", depth: 1, chainPath: ["alice@example.com", "planner", "coder"] },
    auditSeq: 17,
    auditEntryHash: "c".repeat(64),
    ...overrides,
  };
}

const ok = (r: ReturnType<typeof verifyActionReceipt>) => r.ok;
const code = (r: ReturnType<typeof verifyActionReceipt>) => (r.ok ? "OK" : r.code);

describe("issueActionReceipt / verifyActionReceipt", () => {
  it("a valid receipt verifies offline with the public key and the expected arguments and result", () => {
    const receipt = issueActionReceipt(body(), signer);
    expect(receipt).toMatchObject({ receiptVersion: "1.0", keyId: pair.keyId });
    expect(receipt.signature).toMatch(/^[A-Za-z0-9_-]{86}$/);
    const result = verifyActionReceipt(JSON.parse(JSON.stringify(receipt)), { publicKeyPem: pair.publicKeyPem, expectedArgs: ARGS, expectedResult: RESULT });
    expect(result).toEqual({ ok: true, receipt });
  });

  it("contains only hashes: no raw arguments, results or secrets", () => {
    const json = JSON.stringify(issueActionReceipt(body(), signer));
    expect(json).not.toContain("ghp_SECRET");
    expect(json).not.toContain("Fix bug");
    expect(json).not.toContain("created issue");
    expect(json).not.toContain("PRIVATE KEY");
  });

  it("allow receipts (no approval, no delegation) verify too", () => {
    const { approval: _a, delegation: _d, ...rest } = body();
    const receipt = issueActionReceipt({ ...rest, effect: "allow", matchedRuleId: "allow-reads" }, signer);
    expect(ok(verifyActionReceipt(receipt, { publicKeyPem: pair.publicKeyPem }))).toBe(true);
  });

  describe("tampering with ANY signed field fails", () => {
    const receipt = issueActionReceipt(body(), signer);
    const tampered: [string, (r: ActionReceipt) => unknown][] = [
      ["tool", (r) => ({ ...r, tool: "delete_repository" })],
      ["server", (r) => ({ ...r, server: "prod" })],
      ["argsHash (and approval.argsHash, to stay consistent)", (r) => ({ ...r, argsHash: "d".repeat(64), approval: { ...r.approval, argsHash: "d".repeat(64) } })],
      ["resultHash", (r) => ({ ...r, resultHash: "e".repeat(64) })],
      ["isError", (r) => ({ ...r, isError: true })],
      ["approverId", (r) => ({ ...r, approval: { ...r.approval, approverId: "mallory" } })],
      ["approvedAt", (r) => ({ ...r, approval: { ...r.approval, approvedAt: "2026-12-08T09:00:00.000Z" } })],
      ["policyHash", (r) => ({ ...r, policyHash: "f".repeat(64) })],
      ["matchedRuleId", (r) => ({ ...r, matchedRuleId: "allow-everything" })],
      ["auditSeq", (r) => ({ ...r, auditSeq: 18 })],
      ["auditEntryHash", (r) => ({ ...r, auditEntryHash: "0".repeat(64) })],
      ["delegation root", (r) => ({ ...r, delegation: { ...r.delegation, rootPrincipal: "ceo@example.com", chainPath: ["ceo@example.com", "planner", "coder"] } })],
      ["issuedAt", (r) => ({ ...r, issuedAt: "2027-01-01T00:00:00.000Z" })],
      ["requestId", (r) => ({ ...r, requestId: randomUUID() })],
    ];
    it.each(tampered)("%s -> BAD_SIGNATURE", (_name, mutate) => {
      expect(code(verifyActionReceipt(mutate(receipt), { publicKeyPem: pair.publicKeyPem }))).toBe("BAD_SIGNATURE");
    });

    it("structural tampering is rejected by the strict schema", () => {
      const v = (x: unknown) => code(verifyActionReceipt(x, { publicKeyPem: pair.publicKeyPem }));
      expect(v({ ...receipt, extra: "x" })).toBe("INVALID_RECEIPT");
      expect(v({ ...receipt, receiptVersion: "2.0" })).toBe("INVALID_RECEIPT");
      expect(v({ ...receipt, effect: "deny" })).toBe("INVALID_RECEIPT");
      const { approval: _drop, ...noApproval } = receipt;
      expect(v(noApproval)).toBe("INVALID_RECEIPT"); // require_approval without its approval
      expect(v({ ...receipt, approval: { ...receipt.approval, argsHash: "9".repeat(64) } })).toBe("INVALID_RECEIPT"); // approval bound to other args
      expect(v({ ...receipt, signature: receipt.signature.slice(0, -1) })).toBe("INVALID_RECEIPT");
    });
  });

  it("a wrong public key fails (KEY_MISMATCH), and a receipt re-labelled with the other keyId fails the signature", () => {
    const receipt = issueActionReceipt(body(), signer);
    expect(code(verifyActionReceipt(receipt, { publicKeyPem: other.publicKeyPem }))).toBe("KEY_MISMATCH");
    expect(code(verifyActionReceipt({ ...receipt, keyId: other.keyId }, { publicKeyPem: other.publicKeyPem }))).toBe("BAD_SIGNATURE");
    expect(code(verifyActionReceipt(receipt, { publicKeyPem: "not a key" }))).toBe("INVALID_KEY");
    expect(code(verifyActionReceipt(receipt, { publicKeyPem: pair.privateKeyPem }))).toBe("INVALID_KEY");
  });

  describe("domain separation: signatures made for other purposes are not receipt signatures", () => {
    const receipt = issueActionReceipt(body(), signer);
    const { signature: _s, ...unsigned } = receipt;
    const canonical = canonicalJson(unsigned);
    const withSig = (signature: string) => ({ ...receipt, signature });

    it("control: re-signing with the receipt domain verifies (the test construction is sound)", () => {
      const sig = sign(null, Buffer.from(RECEIPT_DOMAIN + canonical, "utf8"), signer.privateKey).toString("base64url");
      expect(ok(verifyActionReceipt(withSig(sig), { publicKeyPem: pair.publicKeyPem }))).toBe(true);
    });

    it.each([
      ["delegation-token domain", DELEGATION_DOMAIN + canonical],
      ["audit-checkpoint domain", "gatezero/audit-checkpoint/v1\n" + canonical],
      ["no domain at all", canonical],
    ])("%s -> BAD_SIGNATURE", (_name, message) => {
      const sig = sign(null, Buffer.from(message, "utf8"), signer.privateKey).toString("base64url");
      expect(code(verifyActionReceipt(withSig(sig), { publicKeyPem: pair.publicKeyPem }))).toBe("BAD_SIGNATURE");
    });

    it("audit-entry signatures (of the body hash, or of the linked entryHash) -> BAD_SIGNATURE", () => {
      expect(code(verifyActionReceipt(withSig(signHash(sha256Hex(canonical), signer)), { publicKeyPem: pair.publicKeyPem }))).toBe("BAD_SIGNATURE");
      expect(code(verifyActionReceipt(withSig(signHash(receipt.auditEntryHash, signer)), { publicKeyPem: pair.publicKeyPem }))).toBe("BAD_SIGNATURE");
    });
  });

  describe("expectedArgs / expectedResult", () => {
    const receipt = issueActionReceipt(body(), signer);
    const key = { publicKeyPem: pair.publicKeyPem };

    it("one changed character in the arguments -> ARGS_MISMATCH", () => {
      expect(code(verifyActionReceipt(receipt, { ...key, expectedArgs: { ...ARGS, title: "Fix bug!" } }))).toBe("ARGS_MISMATCH");
      expect(code(verifyActionReceipt(receipt, { ...key, expectedArgs: { ...ARGS, repo: "apq" } }))).toBe("ARGS_MISMATCH");
      expect(code(verifyActionReceipt(receipt, { ...key, expectedArgs: {} }))).toBe("ARGS_MISMATCH");
    });

    it("reordered keys still match (canonical JSON)", () => {
      const reordered = { token: ARGS.token, title: ARGS.title, repo: ARGS.repo, owner: ARGS.owner };
      expect(ok(verifyActionReceipt(receipt, { ...key, expectedArgs: reordered }))).toBe(true);
    });

    it("the result as delivered (with the receipt attached in _meta.gatezero) matches; a changed result does not", () => {
      const delivered = { ...RESULT, _meta: { gatezero: { receipt } } };
      expect(ok(verifyActionReceipt(receipt, { ...key, expectedResult: delivered }))).toBe(true);
      expect(resultForReceipt(delivered)).toEqual(RESULT);
      expect(code(verifyActionReceipt(receipt, { ...key, expectedResult: { content: [{ type: "text", text: "created issue #43" }] } }))).toBe("RESULT_MISMATCH");
    });

    it("other _meta keys are part of the committed result", () => {
      const withMeta = { ...RESULT, _meta: { traceId: "t-1" } };
      const r = issueActionReceipt(body({ resultHash: receiptHash(resultForReceipt(withMeta)) }), signer);
      expect(ok(verifyActionReceipt(r, { ...key, expectedResult: { ...withMeta, _meta: { ...withMeta._meta, gatezero: { receipt: r } } } }))).toBe(true);
      expect(code(verifyActionReceipt(r, { ...key, expectedResult: RESULT }))).toBe("RESULT_MISMATCH");
    });
  });

  it("never throws, whatever it is given", () => {
    const receipt = issueActionReceipt(body(), signer);
    const circular: Record<string, unknown> = {};
    circular["self"] = circular;
    for (const input of [null, undefined, "x", 42, [], { receiptVersion: "1.0" }]) {
      expect(verifyActionReceipt(input, { publicKeyPem: pair.publicKeyPem }).ok).toBe(false);
    }
    expect(verifyActionReceipt(receipt, { publicKeyPem: pair.publicKeyPem, expectedArgs: circular }).ok).toBe(false);
    expect(verifyActionReceipt(receipt, { publicKeyPem: pair.publicKeyPem, expectedArgs: { n: Number.NaN } }).ok).toBe(false);
  });

  it("refuses to sign an inconsistent body", () => {
    const { approval: _a, ...noApproval } = body();
    expect(() => issueActionReceipt(noApproval, signer)).toThrow();
    expect(() => issueActionReceipt(body({ auditSeq: 0 }), signer)).toThrow();
    expect(() => issueActionReceipt(body({ delegation: { rootPrincipal: "a", subject: "b", depth: 3, chainPath: ["a", "b"] } }), signer)).toThrow();
  });
});
