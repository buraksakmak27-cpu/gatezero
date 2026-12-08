import { describe, expect, it } from "vitest";
import { BudgetLedger, extractCost, formatMinor, parseMajorAmount, parseMinorAmount } from "../../src/budget/index.js";
import { BudgetSchema, parsePolicy, type Budget } from "../../src/policy/index.js";

const budget = (overrides: Partial<Budget> = {}): Budget =>
  BudgetSchema.parse({
    currency: "USD",
    max_per_call_minor: 5000,
    approval_threshold_minor: 1000,
    window_limit_minor: 20_000,
    window_seconds: 86_400,
    cost_extractors: [{ tools: ["create_refund"], arg: "amount", unit: "minor" }],
    ...overrides,
  });

class Clock {
  t = Date.UTC(2026, 11, 8, 12, 0, 0);
  now = () => this.t;
}

describe("exact amount parsing (no floating point)", () => {
  it.each<[unknown, number]>([
    ["12.50", 1250], ["12.5", 1250], [12.5, 1250], ["12", 1200], [12, 1200], ["0.01", 1], ["0", 0], [0.1, 10], [19.99, 1999],
    ["90071992547409.91", Number.MAX_SAFE_INTEGER],
  ])("major %j -> %d minor", (input, expected) => {
    expect(parseMajorAmount(input)).toEqual({ ok: true, amountMinor: expected });
  });

  it.each<[unknown]>([
    ["12.345"], [12.345], [-1], ["-1"], ["-0.50"], [Number.NaN], [Number.POSITIVE_INFINITY], [Number.NEGATIVE_INFINITY], ["1e3"], [1e21],
    [" 12"], ["12 "], ["012"], ["12."], [".5"], [""], ["1,000.00"], ["$12"], [true], [null], [undefined], [{}], [["12"]],
    ["90071992547409.92"], [1e-7],
  ])("major %j is rejected", (input) => {
    expect(parseMajorAmount(input).ok).toBe(false);
  });

  it.each<[unknown, number]>([[1250, 1250], ["1250", 1250], [0, 0], [Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER]])("minor %j -> %d", (input, expected) => {
    expect(parseMinorAmount(input)).toEqual({ ok: true, amountMinor: expected });
  });

  it.each<[unknown]>([[12.5], [-1], [Number.NaN], [Number.POSITIVE_INFINITY], [2 ** 53], ["9007199254740992"], ["1e3"], ["12.50"], ["-5"], [null], [false], ["0012"]])(
    "minor %j is rejected",
    (input) => {
      expect(parseMinorAmount(input).ok).toBe(false);
    },
  );

  it("formats with integer arithmetic", () => {
    expect(formatMinor(1250, "USD")).toBe("USD 12.50");
    expect(formatMinor(5, "EUR")).toBe("EUR 0.05");
    expect(formatMinor(0, "USD")).toBe("USD 0.00");
  });
});

describe("extractCost (fail-closed)", () => {
  const extractors = budget({
    cost_extractors: [
      { tools: ["create_refund"], arg: "amount", unit: "minor" },
      { tools: ["pay_*"], arg: "payment.total", unit: "major" },
      { tools: ["send_sms"], fixed_cost_minor: 7 },
      { tools: ["*"], fixed_cost_minor: 999 }, // never reached for the tools above: first match wins
    ],
  }).cost_extractors;

  it("meters by argument, nested path, or fixed cost; first match wins", () => {
    expect(extractCost("create_refund", { amount: 1250 }, extractors)).toEqual({ metered: true, amountMinor: 1250 });
    expect(extractCost("pay_invoice", { payment: { total: "12.50" } }, extractors)).toEqual({ metered: true, amountMinor: 1250 });
    expect(extractCost("send_sms", { to: "x" }, extractors)).toEqual({ metered: true, amountMinor: 7 });
    expect(extractCost("anything_else", {}, extractors)).toEqual({ metered: true, amountMinor: 999 });
    expect(extractCost("get_repo", {}, budget().cost_extractors)).toEqual({ metered: false });
  });

  it.each<[string, Record<string, unknown>]>([
    ["missing", {}],
    ["negative", { amount: -100 }],
    ["NaN", { amount: Number.NaN }],
    ["Infinity", { amount: Number.POSITIVE_INFINITY }],
    ["float in minor units", { amount: 12.5 }],
    ["wrong type", { amount: { value: 100 } }],
    ["beyond safe integers", { amount: 2 ** 60 }],
  ])("%s cost argument -> error (the gateway denies)", (_name, args) => {
    const result = extractCost("create_refund", args, extractors);
    expect(result.metered).toBe(true);
    expect("error" in result).toBe(true);
  });

  it("major-unit errors are reported too (\"12.345\", nested path missing)", () => {
    expect(extractCost("pay_x", { payment: { total: "12.345" } }, extractors)).toMatchObject({ metered: true, error: expect.stringMatching(/2 decimal/) });
    expect(extractCost("pay_x", { payment: "12.00" }, extractors)).toMatchObject({ metered: true, error: expect.stringMatching(/missing/) });
  });
});

describe("BudgetLedger", () => {
  it("per-call cap: above max_per_call_minor is refused, at the cap is fine", () => {
    const ledger = new BudgetLedger(budget());
    expect(ledger.reserve({ requestId: "r", tool: "t", amountMinor: 5001 })).toMatchObject({ ok: false, code: "EXCEEDS_PER_CALL_CAP" });
    expect(ledger.reserve({ requestId: "r", tool: "t", amountMinor: 5000 })).toMatchObject({ ok: true });
  });

  it("approval threshold: strictly above it requires approval", () => {
    const ledger = new BudgetLedger(budget());
    expect(ledger.reserve({ requestId: "r", tool: "t", amountMinor: 1000 })).toMatchObject({ ok: true, requiresApproval: false });
    expect(ledger.reserve({ requestId: "r", tool: "t", amountMinor: 1001 })).toMatchObject({ ok: true, requiresApproval: true });
    expect(new BudgetLedger(budget({ approval_threshold_minor: undefined })).reserve({ requestId: "r", tool: "t", amountMinor: 5000 })).toMatchObject({
      requiresApproval: false,
    });
  });

  it("reservations count against the window immediately; release gives them back; commit is final", () => {
    const ledger = new BudgetLedger(budget({ window_limit_minor: 5000 }));
    const a = ledger.reserve({ requestId: "a", tool: "t", amountMinor: 3000 });
    if (!a.ok) throw new Error("expected ok");
    expect(a.remainingMinor).toBe(2000);
    expect(ledger.reserve({ requestId: "b", tool: "t", amountMinor: 2001 })).toMatchObject({ ok: false, code: "BUDGET_EXHAUSTED" });
    expect(ledger.status()).toMatchObject({ spentMinor: 0, reservedMinor: 3000, remainingMinor: 2000 });

    expect(ledger.release(a.reservationId)).toBe(true);
    expect(ledger.release(a.reservationId)).toBe(false); // idempotent
    expect(ledger.status()).toMatchObject({ spentMinor: 0, reservedMinor: 0, remainingMinor: 5000 });

    const c = ledger.reserve({ requestId: "c", tool: "t", amountMinor: 4000 });
    if (!c.ok) throw new Error("expected ok");
    expect(ledger.commit(c.reservationId)).toBe(true);
    expect(ledger.commit(c.reservationId)).toBe(false); // idempotent
    expect(ledger.release(c.reservationId)).toBe(false); // no refund after commit
    expect(ledger.status()).toMatchObject({ spentMinor: 4000, reservedMinor: 0, remainingMinor: 1000 });
  });

  it("sliding window: blocks past the cap, allows again once committed spend slides out", () => {
    const clock = new Clock();
    const ledger = new BudgetLedger(budget({ window_limit_minor: 5000, window_seconds: 3600 }), { now: clock.now });
    const spend = (amountMinor: number) => {
      const r = ledger.reserve({ requestId: "x", tool: "t", amountMinor });
      if (r.ok) ledger.commit(r.reservationId);
      return r;
    };
    expect(spend(3000).ok).toBe(true);
    clock.t += 30 * 60_000;
    expect(spend(2000).ok).toBe(true);
    expect(spend(1)).toMatchObject({ ok: false, code: "BUDGET_EXHAUSTED" });
    clock.t += 30 * 60_000; // the first 3000 is now exactly one window old -> out
    expect(ledger.status().spentMinor).toBe(2000);
    expect(spend(3000).ok).toBe(true);
    expect(spend(1).ok).toBe(false);
  });

  it("mandates: per-call and lifetime totals (reserved + committed), per token, all along the chain", () => {
    const ledger = new BudgetLedger(budget());
    const root = { key: "root", currency: "USD", maxPerCallMinor: 2500, maxTotalMinor: 3000 };
    const leafA = { key: "leafA", currency: "USD", maxPerCallMinor: 2500, maxTotalMinor: 3000 };
    const leafB = { key: "leafB", currency: "USD", maxPerCallMinor: 2500, maxTotalMinor: 3000 };
    expect(ledger.reserve({ requestId: "1", tool: "t", amountMinor: 2600, mandates: [root, leafA] })).toMatchObject({ ok: false, code: "MANDATE_EXCEEDED" });
    const first = ledger.reserve({ requestId: "2", tool: "t", amountMinor: 2000, mandates: [root, leafA] });
    expect(first.ok).toBe(true);
    // Sibling B has its own $30 but shares the ROOT's $30 total: only $10 left there.
    expect(ledger.reserve({ requestId: "3", tool: "t", amountMinor: 1500, mandates: [root, leafB] })).toMatchObject({ ok: false, code: "MANDATE_EXCEEDED" });
    expect(ledger.reserve({ requestId: "4", tool: "t", amountMinor: 1000, mandates: [root, leafB] }).ok).toBe(true);
    if (first.ok) ledger.release(first.reservationId);
    expect(ledger.reserve({ requestId: "5", tool: "t", amountMinor: 2000, mandates: [root, leafB] }).ok).toBe(true);
  });

  it("a mandate in another currency is refused", () => {
    const ledger = new BudgetLedger(budget());
    expect(ledger.reserve({ requestId: "1", tool: "t", amountMinor: 1, mandates: [{ key: "k", currency: "EUR", maxPerCallMinor: 9, maxTotalMinor: 9 }] })).toMatchObject({
      ok: false,
      code: "CURRENCY_MISMATCH",
    });
  });

  it("refuses non-integer amounts defensively", () => {
    const ledger = new BudgetLedger(budget());
    for (const amountMinor of [12.5, -1, Number.NaN, 2 ** 60]) {
      expect(ledger.reserve({ requestId: "r", tool: "t", amountMinor })).toMatchObject({ ok: false, code: "INVALID_AMOUNT" });
    }
  });
});

describe("policy `budget` schema", () => {
  const policy = (block: string) => parsePolicy(`version: 1\nname: t\ndefault: deny\nservers: { s: { command: node } }\nrules: []\nbudget:\n${block}`);
  const base = `  currency: USD\n  max_per_call_minor: 5000\n  window_limit_minor: 20000\n  window_seconds: 86400\n  cost_extractors: [{ tools: [create_refund], arg: amount, unit: minor }]\n`;

  it("accepts a valid block and defaults approval_ttl_seconds to 300; policies without one are unchanged", () => {
    const r = policy(base);
    expect(r.ok && r.value.policy.budget?.approval_ttl_seconds).toBe(300);
    expect(parsePolicy(`version: 1\nname: t\ndefault: deny\nservers: { s: { command: node } }\nrules: []\n`).ok).toBe(true);
  });

  it.each([
    ["lowercase currency", base.replace("USD", "usd")],
    ["float amount", base.replace("5000", "50.5")],
    ["negative amount", base.replace("20000", "-1")],
    ["zero per-call cap", base.replace("5000", "0")],
    ["threshold above the per-call cap", `${base}  approval_threshold_minor: 6000\n`],
    ["empty extractors", base.replace(/cost_extractors.*\n/, "cost_extractors: []\n")],
    ["unknown unit", base.replace("unit: minor", "unit: cents")],
    ["extractor with both arg and fixed cost", base.replace("unit: minor }", "unit: minor, fixed_cost_minor: 5 }")],
    ["unknown key", `${base}  overdraft: true\n`],
  ])("rejects %s", (_name, block) => {
    expect(policy(block).ok).toBe(false);
  });
});
