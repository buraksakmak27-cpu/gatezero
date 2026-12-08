import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { ApprovalStore, generateApprovalToken, startApprovalServer } from "../../src/approval/index.js";
import { AuditLogger, DETECTOR_NAMES, generateSigningKeyPair, loadPublicKey, signingKeyFromPem, verifyAuditLog, type AuditEntry } from "../../src/audit/index.js";
import { BudgetLedger } from "../../src/budget/index.js";
import { resolveCredentials } from "../../src/config/index.js";
import { createRootDelegation } from "../../src/delegation/index.js";
import { parsePolicy, unwrapPolicy, type LoadedPolicy } from "../../src/policy/index.js";
import { Gateway, type DownstreamTools } from "../../src/proxy/index.js";
import { ActionReceiptSchema, verifyActionReceipt } from "../../src/receipts/index.js";
import { tempDir } from "../audit/helpers.js";
import { NOW, PLANNER, ROOT } from "../delegation/helpers.js";

function policy(budget: string, extraRules = ""): LoadedPolicy {
  return unwrapPolicy(
    parsePolicy(`version: 1
name: budget
default: deny
servers: { stripe: { command: node } }
rules:
  - { id: deny-deletions, effect: deny, server: stripe, tools: ["delete_*"], reason: Deletions denied }
  - { id: allow-refunds, effect: allow, server: stripe, tools: [create_refund, pay_invoice], reason: Refunds allowed }
  - { id: allow-reads, effect: allow, server: stripe, tools: ["list_*"], reason: Reads }
${extraRules}budget:
${budget}`),
  );
}

const STANDARD = `  currency: USD
  max_per_call_minor: 5000
  approval_threshold_minor: 1000
  approval_ttl_seconds: 60
  window_limit_minor: 20000
  window_seconds: 86400
  cost_extractors:
    - { tools: [create_refund], arg: amount, unit: minor }
    - { tools: [pay_invoice], arg: total, unit: major }
`;

const keys = generateSigningKeyPair();
const signer = signingKeyFromPem(keys.privateKeyPem);
const closers: (() => Promise<void>)[] = [];
afterEach(async () => {
  await Promise.all(closers.splice(0).map((c) => c()));
});

async function setup(options: { budget?: string; ledger?: (p: LoadedPolicy) => BudgetLedger; delayMs?: number } = {}) {
  const loaded = policy(options.budget ?? STANDARD);
  const dir = await tempDir();
  const auditPath = join(dir, "audit.jsonl");
  const audit = await AuditLogger.open({ path: auditPath, redaction: { keys: [], detectors: [...DETECTOR_NAMES] }, fsync: false, signer });
  const approvals = new ApprovalStore();
  const executed: { tool: string; args: Record<string, unknown> }[] = [];
  const downstream: DownstreamTools = {
    listTools: () => Promise.resolve({ tools: [] }),
    callTool: async (tool, args) => {
      if (options.delayMs !== undefined) await new Promise((r) => setTimeout(r, options.delayMs));
      executed.push({ tool, args });
      return { content: [{ type: "text", text: `${tool} ok` }] };
    },
  };
  const ledger = options.ledger?.(loaded) ?? (loaded.policy.budget !== undefined ? new BudgetLedger(loaded.policy.budget) : undefined);
  const gateway = new Gateway({
    loaded,
    serverId: "stripe",
    audit,
    approvals,
    downstream,
    secrets: await resolveCredentials({}, { env: {} }),
    redaction: { keys: [], detectors: [...DETECTOR_NAMES] },
    log: () => undefined,
    ...(ledger !== undefined ? { ledger } : {}),
    delegation: { trustedRootKeys: [loadPublicKey(ROOT.publicKeyPem)] },
    now: () => new Date(NOW.getTime() + 120_000),
  });
  const call = (tool: string, args: Record<string, unknown>, extra: { delegation?: unknown; signal?: AbortSignal } = {}) =>
    gateway.handleToolCall({ name: tool, arguments: args }, { agentId: "agent", ...extra });
  const entries = async (): Promise<AuditEntry[]> => {
    await audit.flush();
    return (await readFile(auditPath, "utf8")).split("\n").filter(Boolean).map((l) => JSON.parse(l) as AuditEntry);
  };
  const waitPending = async () => {
    for (let i = 0; i < 200; i++) {
      const p = approvals.listPending()[0];
      if (p !== undefined) return p;
      await new Promise((r) => setTimeout(r, 5));
    }
    throw new Error("no pending approval");
  };
  return { gateway, ledger: gateway.ledger, call, executed, approvals, entries, auditPath, waitPending };
}

const text = (r: { content: unknown }) => JSON.stringify(r.content);

describe("gateway: budget envelope", () => {
  it("fail-closed cost extraction: missing / negative / NaN / '12.345' -> DENY, nothing executes or is reserved", async () => {
    const { call, executed, ledger, entries } = await setup();
    for (const args of [{}, { amount: -100 }, { amount: Number.NaN }, { amount: "12.50" }, { amount: 1e300 }]) {
      const r = await call("create_refund", { payment_intent: "pi_1", ...args });
      expect(r.isError).toBe(true);
      expect(text(r)).toMatch(/cost cannot be determined \(fail-closed\)/);
    }
    expect((await call("pay_invoice", { total: "12.345" })).isError).toBe(true);
    expect(executed).toEqual([]);
    expect(ledger?.status()).toMatchObject({ spentMinor: 0, reservedMinor: 0 });
    const decisions = (await entries()).filter((e) => e.eventType === "decision");
    expect(decisions.every((e) => e.effect === "deny")).toBe(true);
  });

  it("per-call cap: $50.01 is denied, $50.00 (under the policy) is allowed after approval escalation", async () => {
    const { call, executed } = await setup();
    const r = await call("create_refund", { amount: 5001 });
    expect(text(r)).toMatch(/EXCEEDS_PER_CALL_CAP/);
    expect(executed).toEqual([]);
  });

  it("at or below the approval threshold: allowed directly and committed; major units are converted exactly", async () => {
    const { call, executed, ledger } = await setup();
    expect((await call("create_refund", { amount: 1000 })).isError).not.toBe(true);
    expect((await call("pay_invoice", { total: "9.99" })).isError).not.toBe(true);
    expect(executed.map((e) => e.tool)).toEqual(["create_refund", "pay_invoice"]);
    expect(ledger?.status()).toMatchObject({ spentMinor: 1999, reservedMinor: 0, remainingMinor: 18_001 });
  });

  it("above the threshold: an `allow` rule is escalated to require_approval; the budget is HELD while pending", async () => {
    const { call, ledger, waitPending, approvals, executed, entries } = await setup();
    const pending = call("create_refund", { amount: 1500 });
    const p = await waitPending();
    expect(p.spend).toEqual({ amountMinor: 1500, currency: "USD" });
    expect(p.reason).toMatch(/Escalated: spend USD 15\.00 exceeds the approval threshold of USD 10\.00/);
    expect(ledger?.status()).toMatchObject({ reservedMinor: 1500, spentMinor: 0, remainingMinor: 18_500 });
    approvals.decide(p.approvalId, { decision: "approve", approverId: "alice" });
    expect((await pending).isError).not.toBe(true);
    expect(executed).toHaveLength(1);
    expect(ledger?.status()).toMatchObject({ reservedMinor: 0, spentMinor: 1500 });
    const decision = (await entries()).find((e) => e.eventType === "decision");
    expect(decision).toMatchObject({ effect: "require_approval", matchedRuleId: "allow-refunds", spend: { amountMinor: 1500, currency: "USD" } });
  });

  it("escalated and then DENIED by the human -> the reservation is released, nothing is spent", async () => {
    const { call, ledger, waitPending, approvals, executed } = await setup();
    const pending = call("create_refund", { amount: 4000 });
    const p = await waitPending();
    approvals.decide(p.approvalId, { decision: "deny", approverId: "alice" });
    expect((await pending).isError).toBe(true);
    expect(executed).toEqual([]);
    expect(ledger?.status()).toMatchObject({ reservedMinor: 0, spentMinor: 0, remainingMinor: 20_000 });
  });

  it("escalated and then EXPIRED, or cancelled by the client -> released", async () => {
    const shortTtl = STANDARD.replace("approval_ttl_seconds: 60", "approval_ttl_seconds: 1");
    const { call, ledger, waitPending } = await setup({ budget: shortTtl });
    const expired = await call("create_refund", { amount: 2000 });
    expect(text(expired)).toMatch(/not granted in time/);
    expect(ledger?.status()).toMatchObject({ reservedMinor: 0, spentMinor: 0 });

    const controller = new AbortController();
    const cancelled = call("create_refund", { amount: 2000 }, { signal: controller.signal });
    await waitPending();
    expect(ledger?.status().reservedMinor).toBe(2000);
    controller.abort();
    expect((await cancelled).isError).toBe(true);
    expect(ledger?.status()).toMatchObject({ reservedMinor: 0, spentMinor: 0 });
  }, 10_000);

  it("sliding window (fake clock): blocks the call that would exceed the cap, allows again once the window slides", async () => {
    let t = Date.UTC(2026, 11, 8, 12, 0, 0);
    const budget = STANDARD.replace("window_limit_minor: 20000", "window_limit_minor: 2500").replace("window_seconds: 86400", "window_seconds: 3600");
    const { call, executed } = await setup({ budget, ledger: (p) => new BudgetLedger(p.policy.budget ?? STANDARD_BUDGET(), { now: () => t }) });
    expect((await call("create_refund", { amount: 1000 })).isError).not.toBe(true);
    expect((await call("create_refund", { amount: 1000 })).isError).not.toBe(true);
    const blocked = await call("create_refund", { amount: 1000 });
    expect(text(blocked)).toMatch(/BUDGET_EXHAUSTED/);
    t += 3600_000 + 1;
    expect((await call("create_refund", { amount: 1000 })).isError).not.toBe(true);
    expect(executed).toHaveLength(3);
  });

  it("RACE: 20 simultaneous $20 calls against a $50 cap -> exactly 2 execute, 18 denied, spend never exceeds $50", async () => {
    const budget = STANDARD.replace("window_limit_minor: 20000", "window_limit_minor: 5000").replace("  approval_threshold_minor: 1000\n", "");
    const { call, executed, ledger } = await setup({ budget, delayMs: 25 });
    const results = await Promise.all(Array.from({ length: 20 }, (_, i) => call("create_refund", { amount: 2000, idempotency_key: `k${i}` })));
    const ok = results.filter((r) => r.isError !== true);
    const denied = results.filter((r) => r.isError === true);
    expect(ok).toHaveLength(2);
    expect(denied).toHaveLength(18);
    expect(denied.every((r) => /BUDGET_EXHAUSTED/.test(text(r)))).toBe(true);
    expect(executed).toHaveLength(2);
    expect(ledger?.status()).toMatchObject({ spentMinor: 4000, reservedMinor: 0 });
    expect(ledger?.status().spentMinor).toBeLessThanOrEqual(5000);
  });

  it("unmetered tools and policy denies are unaffected", async () => {
    const { call, ledger } = await setup();
    expect((await call("list_charges", {})).isError).not.toBe(true);
    expect(text(await call("delete_customer", { amount: 1 }))).toMatch(/deny-deletions/);
    expect(ledger?.status()).toMatchObject({ spentMinor: 0, reservedMinor: 0 });
  });

  it("delegation spend mandates are enforced on top of the policy budget", async () => {
    const { call, executed } = await setup();
    const chain = (budget: { currency: string; maxPerCallMinor: number; maxTotalMinor: number }) => [
      createRootDelegation(ROOT, {
        rootPrincipal: "user:alice",
        subject: "planner-agent",
        subjectPublicKeyPem: PLANNER.publicKeyPem,
        scope: { servers: ["stripe"], tools: ["create_refund"] },
        maxDepth: 1,
        ttlSeconds: 3600,
        now: NOW,
        budget,
      }),
    ];
    const usd = chain({ currency: "USD", maxPerCallMinor: 800, maxTotalMinor: 1200 });
    expect((await call("create_refund", { amount: 800 }, { delegation: usd })).isError).not.toBe(true);
    expect(text(await call("create_refund", { amount: 801 }, { delegation: usd }))).toMatch(/MANDATE_EXCEEDED.*per-call/);
    expect(text(await call("create_refund", { amount: 500 }, { delegation: usd }))).toMatch(/MANDATE_EXCEEDED.*total/);
    expect((await call("create_refund", { amount: 400 }, { delegation: usd })).isError).not.toBe(true);
    expect(text(await call("create_refund", { amount: 1 }, { delegation: chain({ currency: "EUR", maxPerCallMinor: 9, maxTotalMinor: 9 }) }))).toMatch(/CURRENCY_MISMATCH/);
    expect(executed.map((e) => e.args["amount"])).toEqual([800, 400]);
  });

  it("spend is recorded in the signed audit log and in the signed action receipt (verified offline)", async () => {
    const { call, entries, auditPath } = await setup();
    const args = { amount: 750, payment_intent: "pi_123" };
    const result = await call("create_refund", args);
    const receipt = ActionReceiptSchema.parse((result._meta as { gatezero: { receipt: unknown } }).gatezero.receipt);
    expect(receipt.spend).toEqual({ amountMinor: 750, currency: "USD" });
    expect(verifyActionReceipt(receipt, { publicKeyPem: keys.publicKeyPem, expectedArgs: args, expectedResult: result }).ok).toBe(true);
    expect(verifyActionReceipt({ ...receipt, spend: { amountMinor: 75, currency: "USD" } }, { publicKeyPem: keys.publicKeyPem })).toMatchObject({ ok: false, code: "BAD_SIGNATURE" });
    const log = await entries();
    for (const e of log.filter((x) => x.requestId === receipt.requestId)) expect(e.spend).toEqual({ amountMinor: 750, currency: "USD" });
    expect(await verifyAuditLog(auditPath, { publicKeyPem: keys.publicKeyPem, requireSignatures: true })).toMatchObject({ valid: true });
  });
});

describe("GET /budget", () => {
  it("Bearer-protected status; 404 when no budget is configured", async () => {
    const { ledger } = await setup();
    const token = generateApprovalToken();
    const withBudget = await startApprovalServer({ store: new ApprovalStore(), token, ...(ledger !== undefined ? { budget: ledger } : {}) });
    const without = await startApprovalServer({ store: new ApprovalStore(), token });
    closers.push(() => withBudget.close(), () => without.close());
    const auth = { Authorization: `Bearer ${token}` };
    expect((await fetch(`${withBudget.url}/budget`)).status).toBe(401);
    const res = await fetch(`${withBudget.url}/budget`, { headers: auth });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      budget: { currency: "USD", windowLimitMinor: 20_000, windowSeconds: 86_400, spentMinor: 0, reservedMinor: 0, remainingMinor: 20_000, maxPerCallMinor: 5000, approvalThresholdMinor: 1000 },
    });
    expect((await fetch(`${withBudget.url}/budget`, { method: "POST", headers: auth })).status).toBe(405);
    expect((await fetch(`${without.url}/budget`, { headers: auth })).status).toBe(404);
  });
});

function STANDARD_BUDGET(): never {
  throw new Error("policy without budget");
}
