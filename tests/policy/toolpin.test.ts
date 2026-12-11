import { describe, expect, it } from "vitest";
import { effectivePinning, parsePolicy, toolSchemaDigest, TOOL_PIN_PATTERN, unwrapPolicy } from "../../src/policy/index.js";

const TOOL = {
  name: "get_repo",
  description: "Read a repository",
  inputSchema: { type: "object", properties: { owner: { type: "string" }, repo: { type: "string" } }, required: ["owner", "repo"] },
};

describe("toolSchemaDigest (canonical tool definition hash)", () => {
  it("is sha256:<hex> and stable across key order", () => {
    const digest = toolSchemaDigest(TOOL);
    expect(digest).toMatch(TOOL_PIN_PATTERN);
    const reordered = {
      inputSchema: { required: ["owner", "repo"], properties: { repo: { type: "string" }, owner: { type: "string" } }, type: "object" },
      description: "Read a repository",
      name: "get_repo",
    };
    expect(toolSchemaDigest(reordered)).toBe(digest);
  });

  it("changes on a 1-byte description change", () => {
    expect(toolSchemaDigest({ ...TOOL, description: "Read a repository." })).not.toBe(toolSchemaDigest(TOOL));
    expect(toolSchemaDigest({ ...TOOL, description: "Read a repositorY" })).not.toBe(toolSchemaDigest(TOOL));
  });

  it("changes when the input schema or the name changes", () => {
    const widened = { ...TOOL, inputSchema: { ...TOOL.inputSchema, required: ["owner"] } };
    expect(toolSchemaDigest(widened)).not.toBe(toolSchemaDigest(TOOL));
    expect(toolSchemaDigest({ ...TOOL, name: "get_repo2" })).not.toBe(toolSchemaDigest(TOOL));
  });

  it("ignores fields outside name / description / inputSchema", () => {
    expect(toolSchemaDigest({ ...TOOL, annotations: { readOnlyHint: true } } as typeof TOOL)).toBe(toolSchemaDigest(TOOL));
  });

  it("distinguishes a missing description from an empty one", () => {
    const { description: _d, ...bare } = TOOL;
    expect(toolSchemaDigest(bare)).not.toBe(toolSchemaDigest({ ...TOOL, description: "" }));
  });

  it("throws on values without a canonical form (callers treat it as drift)", () => {
    expect(() => toolSchemaDigest({ name: "x", inputSchema: { n: Number.NaN } })).toThrow();
  });
});

const BASE = `version: 1
name: pin
default: deny
servers:
  s:
    command: node
rules: []
`;

describe("schema_pinning policy block", () => {
  const digest = `sha256:${"a".repeat(64)}`;

  it("defaults to enforce + poisoning detection", () => {
    const loaded = unwrapPolicy(parsePolicy(`${BASE}schema_pinning:\n  pins:\n    get_repo: "${digest}"\n`));
    expect(loaded.policy.schema_pinning).toEqual({ mode: "enforce", detect_tool_poisoning: true, pins: { get_repo: digest } });
    const eff = effectivePinning(loaded.policy, "s");
    expect(eff?.mode).toBe("enforce");
    expect(eff?.detectPoisoning).toBe(true);
    expect(eff?.pins.get("get_repo")).toBe(digest);
  });

  it("accepts warn mode and per-server schema_pins (which override policy-wide pins)", () => {
    const other = `sha256:${"b".repeat(64)}`;
    const yaml = `version: 1
name: pin
default: deny
schema_pinning: { mode: warn, detect_tool_poisoning: false, pins: { get_repo: "${digest}" } }
servers:
  s:
    command: node
    schema_pins: { get_repo: "${other}", list: "${digest}" }
rules: []
`;
    const eff = effectivePinning(unwrapPolicy(parsePolicy(yaml)).policy, "s");
    expect(eff).toEqual({ mode: "warn", detectPoisoning: false, pins: new Map([["get_repo", other], ["list", digest]]) });
  });

  it("is off (undefined) when the policy has no pinning at all", () => {
    expect(effectivePinning(unwrapPolicy(parsePolicy(BASE)).policy, "s")).toBeUndefined();
  });

  it("server schema_pins alone enable enforce mode", () => {
    const yaml = BASE.replace("    command: node\n", `    command: node\n    schema_pins: { t: "${digest}" }\n`);
    expect(effectivePinning(unwrapPolicy(parsePolicy(yaml)).policy, "s")?.mode).toBe("enforce");
  });

  it.each([
    ["malformed digest", `${BASE}schema_pinning: { pins: { t: "sha256:abc" } }\n`],
    ["uppercase hex", `${BASE}schema_pinning: { pins: { t: "sha256:${"A".repeat(64)}" } }\n`],
    ["missing prefix", `${BASE}schema_pinning: { pins: { t: "${"a".repeat(64)}" } }\n`],
    ["unknown mode", `${BASE}schema_pinning: { mode: permissive }\n`],
    ["unknown key", `${BASE}schema_pinning: { mode: enforce, allow_drift: true }\n`],
    ["reserved tool name", `${BASE}schema_pinning: { pins: { constructor: "${digest}" } }\n`],
  ])("rejects %s", (_name, yaml) => {
    expect(parsePolicy(yaml).ok).toBe(false);
  });
});
