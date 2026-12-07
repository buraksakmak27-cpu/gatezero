import { describe, expect, it } from "vitest";
import { evaluateCondition, evaluatePolicy, lookupArg, type Condition } from "../../src/policy/index.js";
import { CTX, policyWithConditions } from "./helpers.js";

const matches = (conditionsYaml: string, args: Record<string, unknown>): boolean =>
  evaluatePolicy(policyWithConditions(conditionsYaml), { server: "github", tool: "t", arguments: args }, CTX).effect ===
  "allow";

describe("dot-path lookup", () => {
  it("resolves nested paths", () => {
    expect(matches("      - { arg: pull_request.base, equals: main }\n", { pull_request: { base: "main" } })).toBe(true);
    expect(matches("      - { arg: a.b.c.d, equals: 1 }\n", { a: { b: { c: { d: 1 } } } })).toBe(true);
    expect(matches("      - { arg: pull_request.base, equals: main }\n", { pull_request: { base: "dev" } })).toBe(false);
  });

  it("missing paths never match (and never throw)", () => {
    const yaml = "      - { arg: pull_request.base, equals: main }\n";
    expect(matches(yaml, {})).toBe(false);
    expect(matches(yaml, { pull_request: null })).toBe(false);
    expect(matches(yaml, { pull_request: "main" })).toBe(false);
    expect(matches(yaml, { pull_request: {} })).toBe(false);
    expect(matches(yaml, { "pull_request.base": "main" })).toBe(false);
  });

  it("does not traverse arrays, class instances or inherited properties", () => {
    expect(lookupArg({ a: ["x"] }, "a.0")).toEqual({ found: false });
    expect(lookupArg({ a: new Map([["b", 1]]) }, "a.b")).toEqual({ found: false });
    expect(lookupArg({}, "toString")).toEqual({ found: false });
    expect(lookupArg({}, "hasOwnProperty")).toEqual({ found: false });
    expect(lookupArg(Object.create({ inherited: 1 }) as Record<string, unknown>, "inherited")).toEqual({ found: false });
  });

  it("refuses prototype-pollution segments even if they bypass the schema", () => {
    const args = JSON.parse('{"__proto__": {"x": 1}, "a": {"constructor": {"prototype": 1}}}') as Record<string, unknown>;
    expect(Object.hasOwn(args, "__proto__")).toBe(true);
    expect(lookupArg(args, "__proto__.x")).toEqual({ found: false });
    expect(lookupArg(args, "a.constructor")).toEqual({ found: false });
    expect(lookupArg(args, "a.constructor.prototype")).toEqual({ found: false });
    const forged: Condition = { arg: "__proto__.x", op: "equals", value: 1 };
    expect(evaluateCondition(forged, args)).toBe(false);
  });

  it("accepts null-prototype argument objects", () => {
    const args = Object.assign(Object.create(null) as Record<string, unknown>, { owner: "my-org" });
    expect(matches("      - { arg: owner, equals: my-org }\n", args)).toBe(true);
  });
});

describe("operators", () => {
  it("equals / not_equals use strict typing (no coercion)", () => {
    expect(matches("      - { arg: n, equals: 5 }\n", { n: 5 })).toBe(true);
    expect(matches("      - { arg: n, equals: 5 }\n", { n: "5" })).toBe(false);
    expect(matches("      - { arg: s, equals: '5' }\n", { s: 5 })).toBe(false);
    expect(matches("      - { arg: b, equals: true }\n", { b: "true" })).toBe(false);
    expect(matches("      - { arg: b, equals: true }\n", { b: true })).toBe(true);
    expect(matches("      - { arg: s, not_equals: main }\n", { s: "dev" })).toBe(true);
    expect(matches("      - { arg: s, not_equals: main }\n", { s: "main" })).toBe(false);
  });

  it("negative operators never match missing, non-scalar or differently-typed values", () => {
    const ne = "      - { arg: s, not_equals: main }\n";
    expect(matches(ne, {})).toBe(false);
    expect(matches(ne, { s: ["main"] })).toBe(false);
    expect(matches(ne, { s: { v: "main" } })).toBe(false);
    expect(matches(ne, { s: null })).toBe(false);
    expect(matches(ne, { s: 1 })).toBe(false);
    const notIn = "      - { arg: s, not_in: [main, master] }\n";
    expect(matches(notIn, { s: "dev" })).toBe(true);
    expect(matches(notIn, { s: "main" })).toBe(false);
    expect(matches(notIn, { s: ["dev"] })).toBe(false);
    expect(matches(notIn, { s: 7 })).toBe(false);
    expect(matches(notIn, {})).toBe(false);
  });

  it("in", () => {
    const yaml = "      - { arg: owner, in: [my-org, other-org] }\n";
    expect(matches(yaml, { owner: "my-org" })).toBe(true);
    expect(matches(yaml, { owner: "evil-org" })).toBe(false);
    expect(matches(yaml, { owner: ["my-org"] })).toBe(false);
    expect(matches("      - { arg: n, in: [1, 2] }\n", { n: 2 })).toBe(true);
    expect(matches("      - { arg: n, in: [1, 2] }\n", { n: "2" })).toBe(false);
  });

  it("starts_with / ends_with", () => {
    expect(matches("      - { arg: ref, starts_with: feature/ }\n", { ref: "feature/x" })).toBe(true);
    expect(matches("      - { arg: ref, starts_with: feature/ }\n", { ref: "main" })).toBe(false);
    expect(matches("      - { arg: ref, starts_with: '1' }\n", { ref: 123 })).toBe(false);
    expect(matches("      - { arg: path, ends_with: .md }\n", { path: "docs/a.md" })).toBe(true);
    expect(matches("      - { arg: path, ends_with: .md }\n", { path: "docs/a.mdx" })).toBe(false);
  });

  it("glob", () => {
    const yaml = "      - { arg: path, glob: 'docs/*.md' }\n";
    expect(matches(yaml, { path: "docs/readme.md" })).toBe(true);
    expect(matches(yaml, { path: "src/readme.md" })).toBe(false);
    expect(matches(yaml, { path: 42 })).toBe(false);
    expect(matches("      - { arg: v, glob: 'v?.0' }\n", { v: "v1.0" })).toBe(true);
  });

  it("numeric bounds", () => {
    expect(matches("      - { arg: n, gt: 5 }\n", { n: 6 })).toBe(true);
    expect(matches("      - { arg: n, gt: 5 }\n", { n: 5 })).toBe(false);
    expect(matches("      - { arg: n, gte: 5 }\n", { n: 5 })).toBe(true);
    expect(matches("      - { arg: n, lt: 5 }\n", { n: 4.5 })).toBe(true);
    expect(matches("      - { arg: n, lt: 5 }\n", { n: 5 })).toBe(false);
    expect(matches("      - { arg: n, lte: 5 }\n", { n: 5 })).toBe(true);
    expect(matches("      - { arg: n, lte: 5 }\n", { n: "4" })).toBe(false);
    expect(matches("      - { arg: n, gt: 5 }\n", { n: Number.POSITIVE_INFINITY })).toBe(false);
    expect(matches("      - { arg: n, lt: 5 }\n", { n: Number.NaN })).toBe(false);
    expect(matches("      - { arg: n, lt: 5 }\n", { n: Number.NEGATIVE_INFINITY })).toBe(false);
    expect(matches("      - { arg: n, gt: 5 }\n", { n: true })).toBe(false);
  });

  it("all conditions must hold (logical AND)", () => {
    const yaml = "      - { arg: owner, equals: my-org }\n      - { arg: count, lte: 10 }\n";
    expect(matches(yaml, { owner: "my-org", count: 3 })).toBe(true);
    expect(matches(yaml, { owner: "my-org", count: 30 })).toBe(false);
    expect(matches(yaml, { owner: "evil", count: 3 })).toBe(false);
    expect(matches(yaml, { owner: "my-org" })).toBe(false);
  });
});
