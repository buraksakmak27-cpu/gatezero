/** Policy schema for accountability + deterministic compensation plan resolution. */
import { describe, expect, it } from "vitest";
import { accountabilityForRule, inferReversibility, resolveCompensationPlan, structuredResult } from "../../src/accountability/index.js";
import { DEFAULT_COMPENSATION_WINDOW_SECONDS, parsePolicy, unwrapPolicy, type CompensationSpec } from "../../src/policy/index.js";
import { canonicalJson, sha256Hex } from "../../src/utils/canonical.js";

const HEADER = `version: 1
name: acct
default: deny
servers:
  pay: { command: node }
`;
const issues = (rules: string): string[] => {
  const r = parsePolicy(`${HEADER}rules:\n${rules}`);
  return r.ok ? [] : r.error.issues.map((i) => i.message);
};

const POLICY = unwrapPolicy(
  parsePolicy(`${HEADER}rules:
  - id: charge
    effect: allow
    server: pay
    tools: [charge]
    reason: Charges
    accountability: { owner: payments-team, liability_cap_cents: 50000, currency: USD }
    compensation:
      tool: refund_charge
      arg_map: { charge_id: $result.id, amount: $args.amount, currency: $args.currency }
      window_seconds: 3600
  - { id: read, effect: allow, server: pay, tools: [get_balance], read_only: true, reason: r }
  - { id: wire, effect: allow, server: pay, tools: [wire_transfer], accountability: { owner: treasury }, reason: r }
  - { id: no, effect: deny, server: pay, tools: [nuke], reason: r }
`),
);

const SPEC: CompensationSpec = { tool: "refund_charge", arg_map: { charge_id: "$result.id", amount: "$args.amount" }, window_seconds: 60 };
const NOW = new Date(Date.UTC(2026, 11, 7, 12, 0, 0));

describe("policy schema: accountability, reversibility, compensation", () => {
  it("accepts a complete declaration", () => {
    expect(POLICY.policy.rules).toHaveLength(4);
  });

  it("rejects contradictions and malformed declarations", () => {
    const base = "  - { id: a, effect: allow, server: pay, tools: [x], reason: r";
    expect(issues(`${base}, reversibility: compensable }`).join()).toMatch(/requires a compensation block/);
    expect(issues(`${base}, reversibility: irreversible, compensation: { tool: y, arg_map: { id: $args.id } } }`).join()).toMatch(/is compensable, not irreversible/);
    expect(issues(`${base}, accountability: { owner: o, liability_cap_cents: 100 } }`).join()).toMatch(/together/);
    expect(issues(`${base}, compensation: { tool: y, arg_map: { id: "args.id" } } }`).length).toBeGreaterThan(0);
    expect(issues(`${base}, compensation: { tool: y, arg_map: { id: $args.__proto__ } } }`).length).toBeGreaterThan(0);
    expect(issues(`${base}, compensation: { tool: "y*", arg_map: { id: $args.id } } }`).length).toBeGreaterThan(0);
    expect(issues(`${base}, compensation: { tool: y, arg_map: {} } }`).join()).toMatch(/1-32/);
    expect(issues("  - { id: d, effect: deny, server: pay, tools: [x], reason: r, reversibility: irreversible }").length).toBeGreaterThan(0);
  });
});

describe("accountability of a call (from its authorizing rule)", () => {
  it("infers reversibility: declared > compensation > read_only > irreversible", () => {
    expect(inferReversibility({})).toBe("irreversible");
    expect(inferReversibility({ read_only: true })).toBe("reversible");
    expect(inferReversibility({ compensation: SPEC })).toBe("compensable");
    expect(inferReversibility({ read_only: true, reversibility: "irreversible" })).toBe("irreversible");
  });

  it("maps the rule to owner, cap and compensation", () => {
    expect(accountabilityForRule(POLICY.policy, "charge")).toMatchObject({
      reversibility: "compensable",
      accountability: { owner: "payments-team", liabilityCapMinor: 50000, currency: "USD" },
      compensation: { tool: "refund_charge" },
    });
    expect(accountabilityForRule(POLICY.policy, "read")).toEqual({ reversibility: "reversible" });
    expect(accountabilityForRule(POLICY.policy, "wire")).toEqual({ reversibility: "irreversible", accountability: { owner: "treasury" } });
  });

  it("never claims reversibility for unknown or deny rules", () => {
    expect(accountabilityForRule(POLICY.policy, "nope")).toEqual({ reversibility: "irreversible" });
    expect(accountabilityForRule(POLICY.policy, "no")).toEqual({ reversibility: "irreversible" });
    expect(accountabilityForRule(POLICY.policy, null)).toEqual({ reversibility: "irreversible" });
  });
});

describe("resolveCompensationPlan", () => {
  const input = (result: unknown, args: Record<string, unknown> = { amount: 4000 }) => ({ server: "pay", args, result, now: NOW });

  it("maps $args and $result (structuredContent) into a sealed plan", () => {
    const r = resolveCompensationPlan(SPEC, input({ content: [], structuredContent: { id: "ch_1" } }));
    expect(r).toEqual({
      ok: true,
      plan: {
        server: "pay",
        tool: "refund_charge",
        arguments: { amount: 4000, charge_id: "ch_1" },
        argumentsHash: sha256Hex(canonicalJson({ amount: 4000, charge_id: "ch_1" })),
        expiresAt: "2026-12-07T12:01:00.000Z",
      },
    });
  });

  it("reads $result from a single JSON text item when there is no structuredContent", () => {
    const r = resolveCompensationPlan(SPEC, input({ content: [{ type: "text", text: '{"id":"ch_2","status":"ok"}' }] }));
    expect(r.ok && r.plan.arguments).toEqual({ amount: 4000, charge_id: "ch_2" });
    expect(structuredResult({ content: [{ type: "text", text: "not json" }] })).toBeUndefined();
  });

  it("is deterministic (same inputs, same plan and hash)", () => {
    const a = resolveCompensationPlan(SPEC, input({ structuredContent: { id: "x" } }));
    const b = resolveCompensationPlan(SPEC, input({ structuredContent: { id: "x" } }));
    expect(a).toEqual(b);
  });

  it("uses the default window when none is declared", () => {
    const r = resolveCompensationPlan({ ...SPEC, window_seconds: undefined }, input({ structuredContent: { id: "x" } }));
    expect(r.ok && Date.parse(r.plan.expiresAt) - NOW.getTime()).toBe(DEFAULT_COMPENSATION_WINDOW_SECONDS * 1000);
  });

  it("fail-closed: no plan when a mapped value is missing, the result is unstructured, or the call failed", () => {
    expect(resolveCompensationPlan(SPEC, input({ structuredContent: { other: 1 } }))).toMatchObject({ ok: false, reason: expect.stringMatching(/\$result\.id is missing/) });
    expect(resolveCompensationPlan(SPEC, input({ structuredContent: { id: "x" } }, {}))).toMatchObject({ ok: false });
    expect(resolveCompensationPlan(SPEC, input({ content: [{ type: "text", text: "Charged" }] }))).toMatchObject({ ok: false, reason: expect.stringMatching(/no structured content/) });
    expect(resolveCompensationPlan(SPEC, input({ structuredContent: { id: "x" }, isError: true }))).toMatchObject({ ok: false, reason: expect.stringMatching(/error/) });
  });

  it("never traverses inherited or reserved properties", () => {
    const hostile = Object.create({ id: "inherited" }) as Record<string, unknown>;
    expect(resolveCompensationPlan(SPEC, input({ structuredContent: hostile })).ok).toBe(false);
  });

  it("bounds the size of the sealed arguments", () => {
    expect(resolveCompensationPlan(SPEC, input({ structuredContent: { id: "x".repeat(10_000) } }))).toMatchObject({ ok: false, reason: expect.stringMatching(/exceed/) });
  });
});
