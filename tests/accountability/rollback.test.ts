/**
 * Accountability end to end: the gateway seals policyHash + accountability +
 * compensation plans into audit entries and receipts; executeRollback runs
 * the sealed compensation exactly once; remediation claims bind everything
 * for offline verification.
 */
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolResultSchema, type CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { afterEach, describe, expect, it } from "vitest";
import {
  FileReversalLedger,
  MemoryReversalLedger,
  createRemediationClaim,
  executeRollback,
  originalReceiptHash,
  verifyAccountabilityChain,
  verifyRemediationClaim,
  verifyReversalReceipt,
  type CompensationExecutor,
  type ReversalLedger,
} from "../../src/accountability/index.js";
import * as verifyPackage from "../../src/verify/index.js";
import { ApprovalStore } from "../../src/approval/index.js";
import { AuditLogger, DETECTOR_NAMES, generateSigningKeyPair, signingKeyFromPem, type AuditEntry } from "../../src/audit/index.js";
import { parsePolicy, sha256Hex, unwrapPolicy } from "../../src/policy/index.js";
import { Gateway, createGatewayServer, type DownstreamTools } from "../../src/proxy/index.js";
import { ActionReceiptSchema, type ActionReceipt } from "../../src/receipts/index.js";
import { tempDir } from "../audit/helpers.js";

const POLICY_YAML = `version: 1
name: payments
default: deny
servers: { pay: { command: node } }
rules:
  - id: charge
    effect: allow
    server: pay
    tools: [charge]
    reason: Agent may charge customers
    accountability: { owner: payments-team@acme.example, liability_cap_cents: 50000, currency: USD }
    compensation:
      tool: refund_charge
      arg_map: { charge_id: $result.id, amount: $args.amount }
      window_seconds: 3600
  - id: notify
    effect: allow
    server: pay
    tools: [notify_customer]
    reason: Notifications are irreversible
    accountability: { owner: support-team, liability_cap_cents: 10000, currency: USD }
  - id: link-email
    effect: allow
    server: pay
    tools: [link_email]
    reason: Plan would carry PII
    compensation: { tool: unlink_email, arg_map: { email: $args.email } }
  - { id: balance, effect: allow, server: pay, tools: [get_balance], read_only: true, untrusted_source: true, reason: Reads }
`;
const POLICY = unwrapPolicy(parsePolicy(POLICY_YAML));
const keys = generateSigningKeyPair();
const signer = signingKeyFromPem(keys.privateKeyPem);
const other = generateSigningKeyPair();
const otherSigner = signingKeyFromPem(other.privateKeyPem);
const T0 = Date.UTC(2026, 11, 7, 12, 0, 0);

const closers: (() => Promise<void>)[] = [];
afterEach(async () => {
  await Promise.all(closers.splice(0).map((c) => c()));
});

async function setup() {
  const dir = await tempDir();
  const auditPath = join(dir, "audit.jsonl");
  const audit = await AuditLogger.open({ path: auditPath, redaction: { keys: [], detectors: [...DETECTOR_NAMES] }, fsync: false, signer });
  const calls: string[] = [];
  let chargeSeq = 0;
  const downstream: DownstreamTools = {
    listTools: () => Promise.resolve({ tools: [] }),
    callTool: (name, args) => {
      calls.push(`${name}:${JSON.stringify(args)}`);
      if (name === "charge") return Promise.resolve({ content: [{ type: "text", text: "charged" }], structuredContent: { id: `ch_${++chargeSeq}`, status: "succeeded" } });
      return Promise.resolve({ content: [{ type: "text", text: `${name} ok` }] });
    },
  };
  const gateway = new Gateway({
    loaded: POLICY,
    serverId: "pay",
    audit,
    approvals: new ApprovalStore(),
    downstream,
    secrets: {},
    redaction: { keys: [], detectors: [...DETECTOR_NAMES] },
    now: () => new Date(T0),
    log: () => undefined,
  });
  const server = createGatewayServer(gateway);
  const [ct, st] = InMemoryTransport.createLinkedPair();
  await server.connect(st);
  const client = new Client({ name: "agent", version: "1" }, { capabilities: {} });
  await client.connect(ct);
  closers.push(async () => {
    await client.close();
    await server.close();
  });
  const call = (name: string, args: Record<string, unknown>): Promise<CallToolResult> =>
    client.request({ method: "tools/call", params: { name, arguments: args } }, CallToolResultSchema);
  const entries = async (): Promise<AuditEntry[]> => {
    await audit.flush();
    return (await readFile(auditPath, "utf8")).split("\n").filter(Boolean).map((l) => JSON.parse(l) as AuditEntry);
  };
  return { call, entries, auditPath, calls, dir };
}

const receiptOf = (r: CallToolResult): ActionReceipt => ActionReceiptSchema.parse((r._meta as { gatezero?: { receipt?: unknown } }).gatezero?.receipt);

/** Executor that records compensating calls; `fail` makes it return an error result. */
function executor(fail = false): CompensationExecutor & { calls: string[] } {
  const calls: string[] = [];
  const fn = (tool: string, args: Record<string, unknown>) => {
    calls.push(`${tool}:${JSON.stringify(args)}`);
    return Promise.resolve(fail ? { content: [{ type: "text", text: "refund declined" }], isError: true } : { content: [{ type: "text", text: "refunded" }] });
  };
  return Object.assign(fn, { calls });
}

const rollback = (receipt: unknown, ledger: ReversalLedger, exec: CompensationExecutor, extra: Partial<Parameters<typeof executeRollback>[0]> = {}) =>
  executeRollback({ receipt, publicKeyPem: keys.publicKeyPem, signer, executor: exec, ledger, actor: "ops:dana", reason: "charged the wrong customer", now: () => new Date(T0 + 60_000), ...extra });

describe("gateway: policy binding and sealed compensation plans", () => {
  it("binds the policy hash (sha256 of the exact policy bytes) to audit entries and receipts", async () => {
    const { call, entries } = await setup();
    const receipt = receiptOf(await call("charge", { amount: 4000, currency: "USD" }));
    expect(POLICY.policyHash).toBe(sha256Hex(POLICY_YAML));
    expect(unwrapPolicy(parsePolicy(POLICY_YAML)).policyHash).toBe(POLICY.policyHash); // deterministic
    expect(receipt.policyHash).toBe(POLICY.policyHash);
    expect((await entries()).every((e) => e.policyHash === POLICY.policyHash)).toBe(true);
    // One changed byte = a different policy.
    expect(unwrapPolicy(parsePolicy(`${POLICY_YAML}\n`)).policyHash).not.toBe(POLICY.policyHash);
  });

  it("seals reversibility, accountability and the resolved compensation plan into the receipt and audit entry", async () => {
    const { call, entries } = await setup();
    const receipt = receiptOf(await call("charge", { amount: 4000, currency: "USD" }));
    expect(receipt).toMatchObject({
      reversibility: "compensable",
      accountability: { owner: "payments-team@acme.example", liabilityCapMinor: 50000, currency: "USD" },
      compensationPlan: { server: "pay", tool: "refund_charge", arguments: { charge_id: "ch_1", amount: 4000 }, expiresAt: new Date(T0 + 3600_000).toISOString() },
    });
    const exec = (await entries()).find((e) => e.eventType === "execution_result");
    expect(exec).toMatchObject({
      reversibility: "compensable",
      compensationPlan: { tool: "refund_charge", argumentsHash: receipt.compensationPlan?.argumentsHash, expiresAt: receipt.compensationPlan?.expiresAt },
    });
    // The audit log redacts the owner (an email) before hashing; the plan summary holds no values.
    expect(exec?.accountability?.owner).toBe("[REDACTED:email]");
    expect(JSON.stringify(exec?.compensationPlan)).not.toContain("ch_1");
  });

  it("irreversible and read-only calls carry no plan", async () => {
    const { call } = await setup();
    expect(receiptOf(await call("notify_customer", { text: "hi" }))).toMatchObject({ reversibility: "irreversible", accountability: { owner: "support-team" } });
    const read = receiptOf(await call("get_balance", {}));
    expect(read.reversibility).toBe("reversible");
    expect(read.compensationPlan).toBeUndefined();
  });

  it("withholds a plan whose mapped arguments would carry redacted data (PII never enters a receipt)", async () => {
    const { call, entries } = await setup();
    const receipt = receiptOf(await call("link_email", { email: "victim@example.com" }));
    expect(receipt.reversibility).toBe("compensable");
    expect(receipt.compensationPlan).toBeUndefined();
    expect(JSON.stringify(receipt)).not.toContain("victim@example.com");
    expect((await entries()).find((e) => e.eventType === "execution_result")?.reason).toMatch(/no compensation plan: withheld/);
  });
});

describe("executeRollback", () => {
  it("runs exactly the sealed compensation and seals a linked, verifiable ReversalReceipt", async () => {
    const { call } = await setup();
    const receipt = receiptOf(await call("charge", { amount: 4000, currency: "USD" }));
    const exec = executor();
    const out = await rollback(receipt, new MemoryReversalLedger(), exec);
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    expect(exec.calls).toEqual(['refund_charge:{"amount":4000,"charge_id":"ch_1"}']);
    expect(out.reversal).toMatchObject({
      originalReceiptId: receipt.receiptId,
      originalReceiptHash: originalReceiptHash(receipt),
      policyHash: POLICY.policyHash,
      tool: "refund_charge",
      argumentsHash: receipt.compensationPlan?.argumentsHash,
      outcome: "compensated",
      actor: "ops:dana",
    });
    expect(verifyReversalReceipt(out.reversal, { publicKeyPem: keys.publicKeyPem, originalReceipt: receipt })).toMatchObject({ ok: true });
    expect(verifyAccountabilityChain({ receipt, reversal: out.reversal, publicKeyPem: keys.publicKeyPem })).toMatchObject({ ok: true, status: "reversed" });
  });

  it("ALREADY_REVERSED: a second rollback never compensates twice (also concurrently)", async () => {
    const { call } = await setup();
    const receipt = receiptOf(await call("charge", { amount: 4000, currency: "USD" }));
    const ledger = new MemoryReversalLedger();
    const exec = executor();
    const [a, b] = await Promise.all([rollback(receipt, ledger, exec), rollback(receipt, ledger, exec)]);
    expect([a.ok, b.ok].filter(Boolean)).toHaveLength(1);
    expect(exec.calls).toHaveLength(1);
    const third = await rollback(receipt, ledger, exec);
    expect(third).toMatchObject({ ok: false, code: "ALREADY_REVERSED" });
    expect(exec.calls).toHaveLength(1);
  });

  it("the file ledger survives across instances (separate processes) and claims atomically", async () => {
    const { call, dir } = await setup();
    const receipt = receiptOf(await call("charge", { amount: 4000, currency: "USD" }));
    const exec = executor();
    const ledgerDir = join(dir, "reversals");
    const results = await Promise.all([rollback(receipt, new FileReversalLedger(ledgerDir), exec), rollback(receipt, new FileReversalLedger(ledgerDir), exec)]);
    expect(results.filter((r) => r.ok)).toHaveLength(1);
    expect(await rollback(receipt, new FileReversalLedger(ledgerDir), exec)).toMatchObject({ ok: false, code: "ALREADY_REVERSED" });
    expect(exec.calls).toHaveLength(1);
    expect((await new FileReversalLedger(ledgerDir).get(receipt.receiptId))?.status).toBe("reversed");
  });

  it("COMPENSATION_WINDOW_EXPIRED after window_seconds", async () => {
    const { call } = await setup();
    const receipt = receiptOf(await call("charge", { amount: 4000, currency: "USD" }));
    const exec = executor();
    expect(await rollback(receipt, new MemoryReversalLedger(), exec, { now: () => new Date(T0 + 3601_000) })).toMatchObject({ ok: false, code: "COMPENSATION_WINDOW_EXPIRED" });
    expect(exec.calls).toHaveLength(0);
  });

  it("verifies the receipt first: tampered or foreign receipts never run anything", async () => {
    const { call } = await setup();
    const receipt = receiptOf(await call("charge", { amount: 4000, currency: "USD" }));
    const exec = executor();
    const tampered = { ...receipt, compensationPlan: { ...receipt.compensationPlan, arguments: { charge_id: "ch_1", amount: 400000 } } };
    expect(await rollback(tampered, new MemoryReversalLedger(), exec)).toMatchObject({ ok: false, code: "INVALID_RECEIPT" });
    expect(await rollback(receipt, new MemoryReversalLedger(), exec, { publicKeyPem: other.publicKeyPem })).toMatchObject({ ok: false, code: "INVALID_RECEIPT" });
    expect(exec.calls).toHaveLength(0);
  });

  it("NOT_COMPENSABLE for irreversible actions; SERVER_MISMATCH for the wrong executor", async () => {
    const { call } = await setup();
    const exec = executor();
    expect(await rollback(receiptOf(await call("notify_customer", {})), new MemoryReversalLedger(), exec)).toMatchObject({ ok: false, code: "NOT_COMPENSABLE" });
    const charge = receiptOf(await call("charge", { amount: 1, currency: "USD" }));
    expect(await rollback(charge, new MemoryReversalLedger(), exec, { server: "stripe" })).toMatchObject({ ok: false, code: "SERVER_MISMATCH" });
    expect(exec.calls).toHaveLength(0);
  });

  it("checks the audit chain link when given, and refuses on a tampered log", async () => {
    const { call, auditPath } = await setup();
    const receipt = receiptOf(await call("charge", { amount: 4000, currency: "USD" }));
    const exec = executor();
    expect(await rollback(receipt, new MemoryReversalLedger(), exec, { auditLog: { path: auditPath, publicKeyPem: keys.publicKeyPem } })).toMatchObject({ ok: true });
    const lines = (await readFile(auditPath, "utf8")).replace('"effect":"allow"', '"effect":"deny"');
    await writeFile(auditPath, lines);
    const second = receiptOf(await call("charge", { amount: 5, currency: "USD" }));
    expect(await rollback(second, new MemoryReversalLedger(), exec, { auditLog: { path: auditPath, publicKeyPem: keys.publicKeyPem } })).toMatchObject({ ok: false, code: "AUDIT_CHAIN_INVALID" });
    expect(exec.calls).toHaveLength(1);
  });

  it("a failed compensation is sealed (outcome failed), never retried automatically, and supports a claim", async () => {
    const { call } = await setup();
    const receipt = receiptOf(await call("charge", { amount: 4000, currency: "USD" }));
    const ledger = new MemoryReversalLedger();
    const failing = executor(true);
    const out = await rollback(receipt, ledger, failing);
    expect(out).toMatchObject({ ok: false, code: "COMPENSATION_FAILED", reversal: { outcome: "failed", compensationResult: { isError: true } } });
    expect(await rollback(receipt, ledger, executor())).toMatchObject({ ok: false, code: "REVERSAL_ATTEMPTED" });
    if (out.ok || out.reversal === undefined) throw new Error("expected a failed reversal");
    const claim = createRemediationClaim({
      receipt,
      receiptPublicKeyPem: keys.publicKeyPem,
      signer,
      claimant: "acme-finance",
      kind: "compensation_failed",
      reason: "Refund was declined by the processor",
      claimedAmount: { amountMinor: 4000, currency: "USD" },
      reversal: out.reversal,
    });
    expect(claim.ok).toBe(true);
    if (!claim.ok) return;
    expect(verifyAccountabilityChain({ receipt, reversal: out.reversal, claim: claim.claim, publicKeyPem: keys.publicKeyPem })).toMatchObject({ ok: true, status: "claimed" });
  });
});

describe("reversal receipt verification", () => {
  it("rejects tampering, wrong keys, and a link to a different original", async () => {
    const { call } = await setup();
    const receipt = receiptOf(await call("charge", { amount: 4000, currency: "USD" }));
    const otherReceipt = receiptOf(await call("charge", { amount: 1, currency: "USD" }));
    const out = await rollback(receipt, new MemoryReversalLedger(), executor());
    if (!out.ok) throw new Error(out.reason);
    expect(verifyReversalReceipt({ ...out.reversal, actor: "someone-else" }, { publicKeyPem: keys.publicKeyPem })).toMatchObject({ ok: false, code: "BAD_SIGNATURE" });
    expect(verifyReversalReceipt({ ...out.reversal, outcome: "failed" }, { publicKeyPem: keys.publicKeyPem })).toMatchObject({ ok: false });
    expect(verifyReversalReceipt(out.reversal, { publicKeyPem: other.publicKeyPem })).toMatchObject({ ok: false, code: "KEY_MISMATCH" });
    expect(verifyReversalReceipt(out.reversal, { publicKeyPem: keys.publicKeyPem, originalReceipt: otherReceipt })).toMatchObject({ ok: false, code: "LINK_MISMATCH" });
    // A receipt signature is not accepted as a reversal signature (domain separation).
    expect(verifyReversalReceipt(receipt, { publicKeyPem: keys.publicKeyPem })).toMatchObject({ ok: false, code: "INVALID_RECORD" });
  });
});

describe("remediation claims", () => {
  it("irreversible action: a self-contained, offline-verifiable claim binding policy, integrity, taint and owner", async () => {
    const { call } = await setup();
    await call("get_balance", {}); // untrusted source: taints the session
    const receipt = receiptOf(await call("notify_customer", { text: "Your account is closed" }));
    const result = createRemediationClaim({
      receipt,
      receiptPublicKeyPem: keys.publicKeyPem,
      signer,
      claimant: "customer-success",
      kind: "irreversible_action",
      reason: "Wrong customer notified; goodwill credit owed",
      claimedAmount: { amountMinor: 2500, currency: "USD" },
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const claim = JSON.parse(JSON.stringify(result.claim)) as unknown; // survives serialization
    const verified = verifyRemediationClaim(claim, { publicKeyPem: keys.publicKeyPem });
    expect(verified).toMatchObject({
      ok: true,
      claim: {
        policyHash: POLICY.policyHash,
        integrity: "untrusted",
        taintSources: [expect.objectContaining({ tool: "get_balance" })],
        accountability: { owner: "support-team", liabilityCapMinor: 10000, currency: "USD" },
        reversibility: "irreversible",
        receiptHash: originalReceiptHash(receipt),
      },
    });
  });

  it("refuses claims that contradict the receipt", async () => {
    const { call } = await setup();
    const charge = receiptOf(await call("charge", { amount: 4000, currency: "USD" }));
    const notify = receiptOf(await call("notify_customer", {}));
    const base = { receiptPublicKeyPem: keys.publicKeyPem, signer, claimant: "x", reason: "r" } as const;
    expect(createRemediationClaim({ ...base, receipt: charge, kind: "irreversible_action" })).toMatchObject({ ok: false, code: "KIND_MISMATCH" });
    expect(createRemediationClaim({ ...base, receipt: charge, kind: "compensation_failed" })).toMatchObject({ ok: false, code: "KIND_MISMATCH" });
    expect(createRemediationClaim({ ...base, receipt: notify, kind: "irreversible_action", claimedAmount: { amountMinor: 10001, currency: "USD" } })).toMatchObject({ ok: false, code: "EXCEEDS_LIABILITY_CAP" });
    expect(createRemediationClaim({ ...base, receipt: notify, kind: "irreversible_action", claimedAmount: { amountMinor: 1, currency: "EUR" } })).toMatchObject({ ok: false, code: "CURRENCY_MISMATCH" });
    expect(createRemediationClaim({ ...base, receipt: { ...notify, tool: "x" }, kind: "dispute" })).toMatchObject({ ok: false, code: "INVALID_RECEIPT" });
    expect(createRemediationClaim({ ...base, receipt: charge, kind: "dispute" })).toMatchObject({ ok: true });
  });

  it("rejects tampered or re-signed claims", async () => {
    const { call } = await setup();
    const receipt = receiptOf(await call("notify_customer", {}));
    const made = createRemediationClaim({ receipt, receiptPublicKeyPem: keys.publicKeyPem, signer, claimant: "x", kind: "irreversible_action", reason: "r", claimedAmount: { amountMinor: 100, currency: "USD" } });
    if (!made.ok) throw new Error(made.reason);
    const claim = made.claim;
    expect(verifyRemediationClaim({ ...claim, claimedAmount: { amountMinor: 9999, currency: "USD" } }, { publicKeyPem: keys.publicKeyPem })).toMatchObject({ ok: false, code: "BAD_SIGNATURE" });
    // Re-signed by another key with a forged owner: the bound field no longer matches the embedded, gateway-signed receipt.
    const forged = createRemediationClaim({ receipt, receiptPublicKeyPem: keys.publicKeyPem, signer: otherSigner, claimant: "x", kind: "irreversible_action", reason: "r" });
    if (!forged.ok) throw new Error(forged.reason);
    expect(verifyRemediationClaim(forged.claim, { publicKeyPem: other.publicKeyPem, receiptPublicKeyPem: keys.publicKeyPem })).toMatchObject({ ok: true });
    const { signature: _s, ...unsigned } = { ...forged.claim, accountability: { owner: "someone-else" } };
    const { sign } = await import("node:crypto");
    const { canonicalJson } = await import("../../src/utils/canonical.js");
    const resigned = { ...unsigned, signature: sign(null, Buffer.from(`gatezero-claim-v1\n${canonicalJson(unsigned)}`), otherSigner.privateKey).toString("base64url") };
    expect(verifyRemediationClaim(resigned, { publicKeyPem: other.publicKeyPem, receiptPublicKeyPem: keys.publicKeyPem })).toMatchObject({ ok: false, code: "LINK_MISMATCH" });
    // The embedded receipt must verify under the gateway key.
    expect(verifyRemediationClaim(forged.claim, { publicKeyPem: other.publicKeyPem })).toMatchObject({ ok: false, code: "INVALID_RECEIPT" });
  });

  it("is exported from gatezero-core/verify", () => {
    expect(typeof verifyPackage.verifyReversalReceipt).toBe("function");
    expect(typeof verifyPackage.verifyRemediationClaim).toBe("function");
    expect(typeof verifyPackage.verifyAccountabilityChain).toBe("function");
  });
});
